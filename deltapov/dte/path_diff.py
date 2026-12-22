"""Path subtraction `Π_vuln = Path_vuln \\ Path_patch`.

Given two sets of taint paths (one from the vulnerable codebase, one from the
patched codebase), the differential paths are the ones that exist *only* in the
vulnerable version. These are the paths the patch closed off — the core of
the differential taint signature.
"""
from __future__ import annotations

import re
import subprocess
from typing import TYPE_CHECKING, NewType

if TYPE_CHECKING:
    from .joern_wrapper import JoernCLI


# A taint path is an ordered tuple of node labels from source to sink.
# Tuples are hashable so we can use set operations directly.
TaintPath = NewType("TaintPath", tuple[str, ...])


class PathExtractionTimeout(RuntimeError):
    """Raised when joern reachableByFlows exceeds the configured timeout.

    The orchestrator catches this to record a distinct ``joern_timeout``
    failure class — silently returning empty paths would corrupt
    ``Π_vuln \\ Π_patch`` and distort the results.
    """


_LIST_RE = re.compile(r'List\((.*)\)')
_QUOTED_RE = re.compile(r'"([^"]*)"')

# Flow-rendering for reachableByFlows queries.
#
# Do not use Joern's ``.p`` pretty-printer here: it draws each flow as a table
# (``│ … │``), which the ``->``-splitting path parser cannot read, so every flow
# would be dropped silently. We render each path as ONE line, the node ``code`` joined
# by `` -> ``. JavaScript has no ``->`` operator, so the separator cannot collide
# with node code; per-node whitespace is collapsed so a multi-line statement (e.g.
# a template ``return`` spanning lines) stays on a single output line.
_FLOW_MARKER = "@@DTPATH@@"
_FLOW_RENDER = (
    r'.map(p => "' + _FLOW_MARKER + r'" + '
    r'p.elements.map(n => n.code.replaceAll("\\s+", " ").trim).mkString(" -> ")'
    r').l.mkString("\n")'
)


def _parse_joern_flow_lines(stdout: str) -> list[str]:
    """Extract the per-path strings emitted by a ``_FLOW_RENDER`` query.

    Each path is one line ``@@DTPATH@@code -> code -> …``; we return the body
    after the marker so ``_path_from_string`` can split it on ``->``. Lines
    without the marker (Joern banners, ``res`` echoes) are ignored.
    """
    out: list[str] = []
    for ln in stdout.splitlines():
        i = ln.find(_FLOW_MARKER)
        if i == -1:
            continue
        out.append(ln[i + len(_FLOW_MARKER):])
    return out


def subtract_paths(paths_vuln: set[TaintPath], paths_patch: set[TaintPath]) -> set[TaintPath]:
    """Return paths that exist in the vulnerable version but not in the patched version."""
    return paths_vuln - paths_patch


def _parse_joern_list_output(stdout: str) -> list[str]:
    """Extract the items of the last `List(...)` printed by a Joern query.

    Joern prints string results as ``List("a", "b")`` (quoted) for path/flow
    queries, but plain identifiers as ``List(a, b, c)`` (unquoted) for name
    queries like ``cpg.method.parameter.name.l``. Handle both forms.
    """
    list_lines = [ln for ln in stdout.splitlines() if "List(" in ln]
    if not list_lines:
        return []
    inner = _LIST_RE.search(list_lines[-1])
    if not inner:
        return []
    content = inner.group(1).strip()
    if not content:
        return []
    # Prefer quoted form ("a", "b") — used for path/flow results
    quoted = _QUOTED_RE.findall(content)
    if quoted:
        return quoted
    # Fallback: unquoted comma-separated identifiers (parameter names, method names)
    return [item.strip() for item in content.split(",") if item.strip()]


def _path_from_string(s: str) -> TaintPath | None:
    """Convert "src -> mid -> sink" into a TaintPath tuple, or None if malformed."""
    parts = [p.strip() for p in s.split("->") if p.strip()]
    if len(parts) < 2:
        return None
    return TaintPath(tuple(parts))


def extract_paths_from_cpg(
    joern: "JoernCLI",
    cpg_path: str,
    sources: list[str],
    sinks: list[str],
) -> set[TaintPath]:
    """Enumerate source→sink data-flow paths in a CPG via Joern's reachableByFlows.

    For each sink name, query Joern with all sources and collect every flow.
    Returns a set so duplicate paths from multiple sources collapse.

    Note: This relies on the JS-CPG providing identifier-based source naming.
    Real-world queries may need richer Scala expressions per CWE; the per-CWE
    strategy module can specialise this later.
    """
    paths: set[TaintPath] = set()
    sources_repr = ", ".join(f'"{s}"' for s in sources)
    for sink in sinks:
        query = (
            f'cpg.call.name("{sink}").reachableByFlows('
            f"cpg.identifier.name({sources_repr})){_FLOW_RENDER}"
        )
        try:
            stdout = joern.query(cpg_path, query)
        except subprocess.TimeoutExpired as exc:
            raise PathExtractionTimeout(
                f"joern reachableByFlows timed out (sink={sink}, "
                f"cpg={cpg_path}, timeout={exc.timeout}s)"
            ) from exc
        for raw_path in _parse_joern_flow_lines(stdout):
            path = _path_from_string(raw_path)
            if path is not None:
                paths.add(path)
    return paths


def extract_property_write_paths(
    joern: "JoernCLI",
    cpg_path: str,
    sources: list[str],
) -> set[TaintPath]:
    """Enumerate source→(property-write) flows, e.g. ``object[key] = value``.

    The named-call sink model (``extract_paths_from_cpg``) misses prototype
    pollution: the dangerous sink is a computed-member assignment, NOT a named
    call. Verified on a synthetic CPG: for ``object[key]=source[key]``
    the named-call query (``merge``) returns ``List()`` while this query returns
    the flow. Joern models the write as an assignment whose target is an
    ``<operator>.indexAccess`` call.

    Additive: callers union these paths with the named-call paths before the
    ``Π_vuln \\ Π_patch`` subtraction. For guard-style patches the write exists
    in BOTH versions (the added ``if(key==='__proto__')return`` is intra-path,
    not a path deletion), so Π stays ∅ — but now as *structural* evidence, not a
    sink-extraction blind spot.
    """
    if not sources:
        return set()
    sources_repr = ", ".join(f'"{s}"' for s in sources)
    query = (
        'cpg.assignment.where(_.target.isCall.name(".*indexAccess.*"))'
        f".reachableByFlows(cpg.identifier.name({sources_repr})){_FLOW_RENDER}"
    )
    try:
        stdout = joern.query(cpg_path, query)
    except subprocess.TimeoutExpired as exc:
        raise PathExtractionTimeout(
            f"joern property-write reachableByFlows timed out "
            f"(cpg={cpg_path}, timeout={exc.timeout}s)"
        ) from exc
    paths: set[TaintPath] = set()
    for raw_path in _parse_joern_flow_lines(stdout):
        path = _path_from_string(raw_path)
        if path is not None:
            paths.add(path)
    return paths


def diagnose_extraction(
    joern: "JoernCLI",
    cpg_path: str,
    sources: list[str],
    sinks: list[str],
) -> dict:
    """Probe a CPG to explain why ``extract_paths_from_cpg`` returned no paths.

    For each source name, count matching identifiers; for each sink name, count
    matching calls. This distinguishes three reasons for an empty result:
      - source absent (Σ wrong)   → ``sources_in_cpg[s] == 0``
      - sink absent (catalog miss) → ``sinks_in_cpg[k] == 0``
      - both present yet 0 paths   → Joern reachability limitation

    A value of ``-1`` indicates the diagnostic query itself timed out; the
    sentinel is preserved (not raised) so a single slow probe does not lose
    the rest of the diagnostic.
    """
    sources_in_cpg: dict[str, int] = {}
    sinks_in_cpg: dict[str, int] = {}
    for src in sources:
        try:
            stdout = joern.query(cpg_path, f'cpg.identifier.name("{src}").name.l')
            sources_in_cpg[src] = len(_parse_joern_list_output(stdout))
        except subprocess.TimeoutExpired:
            sources_in_cpg[src] = -1
    for sink in sinks:
        try:
            stdout = joern.query(cpg_path, f'cpg.call.name("{sink}").name.l')
            sinks_in_cpg[sink] = len(_parse_joern_list_output(stdout))
        except subprocess.TimeoutExpired:
            sinks_in_cpg[sink] = -1
    return {"sources_in_cpg": sources_in_cpg, "sinks_in_cpg": sinks_in_cpg}
