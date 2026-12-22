"""Differential Taint Signature extractor — entry point of DTE.

Inputs:
  - pre-patch source tree (vulnerable)
  - post-patch source tree (fixed)
  - advisory dict (CVE/GHSA — optional, used only to select sink catalog by CWE)

Output: TaintSignature ⟨Σ, Π, Δ, ¬San⟩

Hard rule: this module MUST NOT read pre-labeled metadata (e.g., the
`metadata.json` files in `dataset/npm/CVE-XXXX/`). Those files are oracles
for evaluation, not pipeline input. Real-world CVEs only ship with an advisory
text and a fix commit; the pipeline must work from those alone.
"""
from __future__ import annotations

import logging
import re
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Optional

log = logging.getLogger(__name__)

from .patch_parser import parse_patch
from .path_diff import (
    TaintPath,
    diagnose_extraction,
    extract_paths_from_cpg,
    extract_property_write_paths,
    subtract_paths,
)

if TYPE_CHECKING:
    from .joern_wrapper import JoernCLI


# Sink catalog — what counts as a sink per CWE class.
# Kept here (not in metadata.json) so the pipeline does not depend on a
# per-CVE label file. Per-CWE strategy modules can extend this later.

SINK_CATALOG: dict[str, list[str]] = {
    # Prototype pollution: dynamic property assignment + recursive merge utils
    "CWE-1321": ["merge", "defaultsDeep", "set", "setWith", "assignWith", "assign"],
    # Command injection (OS command injection): child_process family
    "CWE-78": ["exec", "execSync", "spawn", "spawnSync", "execFile"],
    # Command injection (generic): same child_process sinks. Advisories label
    # npm command-injection bugs as either CWE-77 or CWE-78, so both need an
    # entry; a class missing here has no sinks and yields an empty Π without any error.
    "CWE-77": ["exec", "execSync", "spawn", "spawnSync", "execFile"],
    # Path traversal: filesystem read/write with user-controlled path
    "CWE-22": ["readFile", "readFileSync", "createReadStream", "open", "unlink"],
    # Code injection: dynamic code-construction sinks (eval / Function ctor).
    # Covers patches that delete the dangerous call itself (e.g. thenify
    # removed `eval(...)`).
    "CWE-94": ["eval", "Function"],
}


# Heuristic keyword → CWE map for inferring CWE from advisory summaries.
# `[\s_-]*` covers spaces, underscores, hyphens — common across advisory formats
# (GHSA "prototype pollution", this dataset's "prototype_pollution", "path-traversal").
_CWE_KEYWORDS: list[tuple[str, str]] = [
    (r"prototype[\s_-]*pollut", "CWE-1321"),
    (r"command[\s_-]*inject|os[\s_-]*command|shell[\s_-]*inject", "CWE-78"),
    (r"path[\s_-]*travers|directory[\s_-]*travers", "CWE-22"),
    (r"code[\s_-]*inject|eval[\s_-]*inject", "CWE-94"),
    (r"redos|regular[\s_-]*expression[\s_-]*denial", "CWE-1333"),
]


@dataclass
class TaintSignature:
    """⟨Σ, Π, Δ, ¬San⟩ — the differential taint signature of a vulnerability."""

    cve_id: Optional[str]
    cwe: str
    package: Optional[str]
    sigma: list[str] = field(default_factory=list)         # Σ — sources
    pi: list[TaintPath] = field(default_factory=list)      # Π — vuln-only paths
    delta: list[str] = field(default_factory=list)         # Δ — sanitization gap (added guards)
    not_san: list[str] = field(default_factory=list)       # ¬San — missing sanitizers
    function_hints: list[str] = field(default_factory=list)  # function names found in Δ matching sink catalog
    patch_functions: list[str] = field(default_factory=list)  # enclosing fn(s) of each hunk (git section headers) — pinpoints the modified function
    diagnostics: dict = field(default_factory=dict)  # populated when Π_vuln or Π_patch is empty; explains why

    def to_dict(self) -> dict:
        d = asdict(self)
        # Make TaintPath tuples JSON-friendly
        d["pi"] = [list(p) for p in self.pi]
        return d


def advisory_to_cwe(advisory: Optional[dict]) -> str:
    """Pick a CWE id from an advisory dict.

    Prefer an explicit ``cwe_ids`` field. Fall back to keyword matching against
    the ``summary`` text. Return ``CWE-Unknown`` when nothing matches; the
    caller can still proceed with a generic sink set.
    """
    if not advisory:
        return "CWE-Unknown"
    cwe_ids = advisory.get("cwe_ids")
    if cwe_ids:
        return cwe_ids[0] if isinstance(cwe_ids, list) else str(cwe_ids)
    # Match keywords against any free-text field the advisory exposes. Different
    # dataset formats use different names — GHSA uses `summary`, this repo's
    # `dataset/npm/CVE-XXXX/metadata.json` uses `vuln_type`.
    haystack = " ".join(
        str(advisory.get(field) or "")
        for field in ("summary", "vuln_type", "title", "description")
    ).lower()
    for pattern, cwe in _CWE_KEYWORDS:
        if re.search(pattern, haystack):
            return cwe
    return "CWE-Unknown"


# Patch derivation from two source trees

def compute_patch_between(pre_dir: Path, post_dir: Path) -> str:
    """Run ``diff -urN pre post`` to produce a unified diff string.

    We compute the patch ourselves rather than asking the caller to provide it,
    so the pipeline only needs the two source trees as input.
    """
    pre_dir = Path(pre_dir); post_dir = Path(post_dir)
    result = subprocess.run(
        ["diff", "-urN", str(pre_dir), str(post_dir)],
        capture_output=True,
        text=True,
    )
    # `diff` exits 1 when files differ — that's expected, not an error.
    if result.returncode > 1:
        raise RuntimeError(f"diff failed: {result.stderr}")
    return result.stdout


# Large-file slicing — extract only patch-relevant lines before Joern analysis

_HUNK_RE = re.compile(r"^@@ -(\d+),?\d* \+\d+,?\d* @@")
_LARGE_FILE_BYTES = 50_000  # files larger than this are sliced


def _extract_patch_slice(source: str, diff_text: str, window: int = 300) -> str:
    """Return only the lines near each patch hunk (±window lines).

    For large minified or concatenated JS files, passing the full file to Joern
    causes CPG-build / query timeouts. We restrict analysis to the functions the
    patch actually touches — sufficient to capture the taint flow of interest.
    """
    lines = source.splitlines()
    n = len(lines)
    hunk_starts: list[int] = []
    for dl in diff_text.splitlines():
        m = _HUNK_RE.match(dl)
        if m:
            hunk_starts.append(int(m.group(1)))
    if not hunk_starts:
        return source
    include: set[int] = set()
    for start in hunk_starts:
        lo = max(0, start - 1 - window)
        hi = min(n, start - 1 + window)
        include.update(range(lo, hi))
    return "\n".join(lines[i] for i in sorted(include))


# Δ — sanitization delta

# Lines that look like a guard/sanitizer: comparisons, throws, returns under condition.
_GUARD_RE = re.compile(
    r"(if\s*\(|throw\b|return\s*;|continue\s*;|=== ['\"]|!==\s*['\"]|"
    r"hasOwnProperty|Object\.prototype|__proto__|constructor|prototype)"
)


def extract_function_hints(delta_lines: list[str], sink_catalog: dict[str, list[str]]) -> list[str]:
    """Scan Δ lines for function names that appear in the sink catalog.

    Patch commits often include test cases or comments that name the vulnerable
    function (e.g. ``_.defaultsDeep({}, ...)``). Extracting these gives the LLM
    a ranked hint instead of forcing it to guess from a generic candidate list.

    Returns a deduplicated list ordered by first appearance in delta.
    """
    all_sinks = {fn for fns in sink_catalog.values() for fn in fns}
    seen: list[str] = []
    for line in delta_lines:
        for fn in all_sinks:
            if fn not in seen and re.search(r'\b' + re.escape(fn) + r'\s*\(', line):
                seen.append(fn)
    return seen


def sanitization_delta(diff_text: str) -> list[str]:
    """Extract added lines that look like sanitization guards.

    Heuristic — we keep added lines containing comparison/throw/early-return
    syntax or known dangerous identifiers (``__proto__``, ``constructor``,
    ``prototype``, ``hasOwnProperty``). Filters out arbitrary added code such
    as logging or whitespace changes.
    """
    info = parse_patch(diff_text)
    return [line for line in info["added_lines"] if _GUARD_RE.search(line)]


# Σ — sources from CPG

def _list_function_params(joern: "JoernCLI", cpg: Path) -> list[str]:
    """Return parameter names of methods in the CPG (Σ candidates).

    For feasibility we treat *all* user-defined function params as potential
    sources. A more precise version would restrict to functions that the patch
    actually changed; we leave that as a refinement.
    """
    query = "cpg.method.parameter.name.dedup.l"
    raw = joern.query(cpg, query)
    # Reuse the List(...) parser from path_diff
    from .path_diff import _parse_joern_list_output
    names = _parse_joern_list_output(raw)
    # Filter Joern internals like "this", "_tmp_...", "self"
    return [n for n in names if not n.startswith("_") and n not in {"this", "self"}]


# extract_signature — top-level orchestrator

def extract_signature(
    pre_patch_dir: Path,
    post_patch_dir: Path,
    advisory: Optional[dict],
    joern: "JoernCLI",
    diff_text: Optional[str] = None,
) -> TaintSignature:
    """Derive a TaintSignature from two source trees + an optional advisory.

    Steps:
      1. Build CPG for pre and post trees.
      2. Pick CWE from advisory; pick sink list from SINK_CATALOG.
      3. Σ = function parameters in pre-patch CPG.
      4. Π_vuln, Π_patch = source→sink paths in pre and post; Π = Π_vuln \\ Π_patch.
      5. Δ = sanitization-shaped lines added by the patch (auto-diff).
      6. ¬San (provisional) = same as Δ — every added guard is a missing sanitizer
         in the vuln version. Refining this requires per-strategy analysis.
    """
    pre_patch_dir = Path(pre_patch_dir); post_patch_dir = Path(post_patch_dir)

    # 0. For large JS files, slice to patch-relevant lines before Joern parses them.
    #    This prevents CPG-build timeouts on big concatenated libraries (e.g. lodash.js).
    if diff_text:
        for js in list(pre_patch_dir.glob("*.js")) + list(post_patch_dir.glob("*.js")):
            content = js.read_text(encoding="utf-8")
            if len(content.encode()) > _LARGE_FILE_BYTES:
                sliced = _extract_patch_slice(content, diff_text)
                js.write_text(sliced, encoding="utf-8")
                log.info(
                    "sliced %s for Joern: %d → %d chars (patch-relevant only)",
                    js.name, len(content), len(sliced),
                )

    # 1. Build CPGs
    cpg_pre = joern.parse(pre_patch_dir, pre_patch_dir / "_cpg_pre.bin")
    cpg_post = joern.parse(post_patch_dir, post_patch_dir / "_cpg_post.bin")

    # 2. Advisory → CWE → sink catalog
    cwe = advisory_to_cwe(advisory)
    sinks = SINK_CATALOG.get(cwe, [])

    # 3. Σ from pre-patch CPG
    sigma = _list_function_params(joern, cpg_pre)

    # 4. Π = paths in pre but not in post
    diagnostics: dict = {}
    if sinks and sigma:
        paths_vuln = extract_paths_from_cpg(joern, cpg_pre, sources=sigma, sinks=sinks)
        paths_patch = extract_paths_from_cpg(joern, cpg_post, sources=sigma, sinks=sinks)
        # Prototype pollution: the dangerous sink is a computed-member write
        # (object[key] = value), not a named call — the named-call query misses
        # it. Union property-write flows into both versions
        # before subtraction so Π reflects the real sink.
        if cwe == "CWE-1321":
            paths_vuln |= extract_property_write_paths(joern, cpg_pre, sources=sigma)
            paths_patch |= extract_property_write_paths(joern, cpg_post, sources=sigma)
        pi = sorted(subtract_paths(paths_vuln, paths_patch))
        # When extraction yields nothing, probe the CPGs so we can
        # distinguish Σ/sink/Joern blindness from genuine "patch closed all paths".
        if not paths_vuln:
            diagnostics["pre"] = diagnose_extraction(joern, cpg_pre, sigma, sinks)
            log.info("Π_vuln empty — diagnostics: %s", diagnostics["pre"])
        if not paths_patch:
            diagnostics["post"] = diagnose_extraction(joern, cpg_post, sigma, sinks)
    else:
        pi = []
        diagnostics["skipped"] = {"reason": "no_sinks" if not sinks else "no_sigma"}

    # 5. Δ — use provided diff when available (e.g. from dataset/npm/patch.diff),
    # otherwise auto-compute from the two trees. Auto-compute yields empty Δ
    # when the trees are identical (e.g. patch application failed upstream).
    if diff_text is None:
        diff_text = compute_patch_between(pre_patch_dir, post_patch_dir)
    delta = sanitization_delta(diff_text)

    # patch_functions — git section headers name the enclosing function of each
    # modified hunk (e.g. ``module.exports = function extend()``). This pinpoints
    # WHICH function the patch changed, the strongest hint for picking the public
    # API to invoke in PoV synthesis (the LLM otherwise guesses ``merge``/etc.).
    patch_functions = parse_patch(diff_text).get("section_headers", [])

    # 6. ¬San — heuristic: every Δ entry implies an absent sanitizer in vuln
    not_san = list(delta)

    # 7. function_hints — sink names mentioned in Δ (test cases / comments in
    #    the fix commit); gives the LLM a prioritized function name over the
    #    generic candidate_sinks list.
    function_hints = extract_function_hints(delta, SINK_CATALOG)

    return TaintSignature(
        cve_id=(advisory or {}).get("cve_id"),
        cwe=cwe,
        package=(advisory or {}).get("package"),
        sigma=sigma,
        pi=pi,
        delta=delta,
        not_san=not_san,
        function_hints=function_hints,
        patch_functions=patch_functions,
        diagnostics=diagnostics,
    )
