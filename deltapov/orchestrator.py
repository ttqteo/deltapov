"""End-to-end pipeline glue.

Walks one CVE folder through the four sub-modules:

    advisory + source trees ──► extract_signature ──► TaintSignature
                                                         │
                                                         ▼
                                              constraint_builder
                                                         │ SMT2
                                                         ▼
                                                   solve_smt2
                                                         │ Z3 model
                                                         ▼
                                          strategy.build_pov_template
                                                         │ template
                                                         ▼
                              [optional] LLMConcretizer.concretize
                                                         │ runnable JS
                                                         ▼
                                            DockerRunner.run
                                                         │ SandboxResult
                                                         ▼
                                              build_verdict
                                                         │
                                                         ▼
                                                     Verdict

The orchestrator does NOT implement any analysis itself — it just coordinates
the seam between modules and persists per-CVE artifacts when an
``artifacts_dir`` is supplied.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Optional

from deltapov.dte.joern_wrapper import JoernCLI
from deltapov.dte.path_diff import PathExtractionTimeout
from deltapov.dte.taint_signature import TaintSignature, extract_signature
from deltapov.observability.recorder import NullRecorder, RunRecorder
from deltapov.synthesis.constraint_builder import build_smt2
from deltapov.synthesis.pbt_execute import execute_spec as _pbt_execute_spec
from deltapov.synthesis.pbt_execute import finalise_pbt_run as _pbt_finalise
from deltapov.synthesis.pbt_execute import maybe_reflect_callshape as _pbt_reflect
from deltapov.synthesis.strategies import DEFAULT_REGISTRY
from deltapov.synthesis.strategies.base import PoVStrategy, StrategyRegistry
from deltapov.synthesis.z3_solver import solve_smt2
from deltapov.validator.docker_runner import (
    DockerRunner,
    RunnerError,
    SandboxResult,
)
from deltapov.validator.verdict import Verdict, build_verdict


log = logging.getLogger(__name__)


class OrchestratorError(RuntimeError):
    pass


# Dataset layout helpers


def _read_advisory(cve_dir: Path) -> dict:
    """Load advisory metadata if present. We accept either ``advisory.json`` or
    ``metadata.json`` (the historical name in ``dataset/npm/``)."""
    for name in ("advisory.json", "metadata.json"):
        path = cve_dir / name
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
    return {}


# Patch-context snippet injection — derives the location of the modified
# function purely from ``patch.diff`` (legitimate pipeline input), then
# slices ±N lines around the FIRST changed JS hunk from the pre-patch
# source. This is the strongest signal we can hand the LLM about the
# package's actual API surface without leaking the ground-truth sink from
# ``oracle.json`` (which is reserved for the validator's success criterion).
#
# Motivation (seen on CVE-2018-3733): on obscure packages whose
# README excerpt doesn't surface the JS API, retry-3 + iterative refinement
# all guess wrong export names. The patched hunk shows the model the real
# function signature, so it stops inventing methods like ``readFileSync``.
_TEST_DIRS = ("/test/", "/tests/", "/spec/", "/__tests__/", "/fixtures/")
_SKIP_FILES = ("package.json", "package-lock.json", "yarn.lock", ".gitignore")

# Failure classes that benefit from another LLM attempt with refinement
# context. ``synthesis_no_trigger`` is the obvious one (the model's payload
# missed the oracle). ``validation_runtime_error`` covers ``TypeError`` /
# ``ReferenceError`` from incomplete mocks or wrong arg types — fixable by
# showing the model the stderr trace in the next attempt. Everything else
# (timeouts, missing modules, infra daemon errors) just wastes API calls.
_RETRYABLE_FAILURE_CLASSES = frozenset({
    "synthesis_no_trigger",
    "validation_runtime_error",
    "synthesis_llm_error",
})


def _extract_patch_context_snippet(
    pre_dir: Path,
    diff_text: Optional[str],
    context_lines: int = 12,
) -> Optional[dict]:
    """Locate the first non-test JS hunk in ``diff_text`` and return a slice
    of the pre-patch source around it.

    Inputs are strictly from the legitimate pipeline contract (patch.diff +
    pre source tree). No oracle.json, no sink ground truth, no advisory
    location field. Returns ``None`` silently when no qualifying hunk found
    or pre source unavailable.

    Returns ``{"file", "hunk_range", "snippet", "snippet_start_line"}`` —
    ``hunk_range`` is the source-line range the patch touched (for the
    prompt comment header), ``snippet_start_line`` is the absolute line in
    the pre source where the snippet begins.
    """
    if not diff_text:
        return None
    try:
        from deltapov.dte.patch_parser import parse_patch
        parsed = parse_patch(diff_text)
    except Exception:  # malformed diff — fall through to no-snippet
        return None

    # Pick the first hunk that touches a real JS source file (skip tests +
    # package metadata). ``source_start`` is 1-based per unidiff.
    chosen = None
    for hunk in parsed.get("hunks", []):
        f = hunk.get("file", "")
        if not f.endswith(".js"):
            continue
        if any(td in f"/{f}" for td in _TEST_DIRS):
            continue
        if any(f.endswith(sf) for sf in _SKIP_FILES):
            continue
        chosen = hunk
        break
    if chosen is None:
        return None

    src_basename = Path(chosen["file"]).name
    candidates = list(pre_dir.rglob(src_basename))
    if not candidates:
        return None
    try:
        lines = candidates[0].read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return None

    src_start = chosen["source_start"]
    src_len = chosen.get("source_length", 0) or 0
    # Center the window on the patched region, then expand by context_lines
    # on each side. Clamp at file boundaries.
    region_start = max(0, src_start - 1 - context_lines)
    region_end = min(len(lines), src_start - 1 + src_len + context_lines)
    snippet = "\n".join(lines[region_start:region_end])
    return {
        "file": chosen["file"],
        "hunk_range": f"{src_start}-{src_start + max(src_len - 1, 0)}",
        "snippet": snippet,
        "snippet_start_line": region_start + 1,
    }


def _materialise_source_trees(
    cve_dir: Path, work_dir: Path
) -> tuple[Path, Path, Optional[str]]:
    """Build pre/post-patch source trees from the dataset folder.

    Returns ``(pre, post, original_diff_text)``. ``original_diff_text`` is set
    to the raw content of ``patch.diff`` whenever the file exists — even when
    the shell ``patch`` command fails to apply it. Callers can pass it directly
    to ``extract_signature`` so DTE can still extract Δ from the diff content
    without depending on the two trees being different.

    The pilot dataset stores ``vulnerable.js`` (pre) plus a ``patch.diff``. We
    copy the JS into ``pre/`` and apply the patch via ``patch -p1`` into a
    twin ``post/`` tree. CVEs that ship pre/post folders directly are also
    supported — those just get copied verbatim.
    """
    pre = work_dir / "pre"
    post = work_dir / "post"

    explicit_pre = cve_dir / "pre"
    explicit_post = cve_dir / "post"
    if explicit_pre.is_dir() and explicit_post.is_dir():
        shutil.copytree(explicit_pre, pre)
        shutil.copytree(explicit_post, post)
        return pre, post, None

    pre.mkdir(parents=True)
    post.mkdir(parents=True)
    js_files = list(cve_dir.glob("*.js"))
    if not js_files:
        # No local source — try to fetch pre-patch file from fix_commit in advisory.
        advisory = _read_advisory(cve_dir)
        fetched = _fetch_pre_patch_from_commit(advisory, cve_dir / "patch.diff", pre)
        if not fetched:
            raise OrchestratorError(
                f"{cve_dir}: no *.js source and fix_commit fetch failed — cannot build trees"
            )
        for f in pre.iterdir():
            shutil.copy2(f, post / f.name)
    else:
        for js in js_files:
            shutil.copy2(js, pre / js.name)
            shutil.copy2(js, post / js.name)

    original_diff: Optional[str] = None
    patch_file = cve_dir / "patch.diff"
    if patch_file.exists():
        original_diff = patch_file.read_text(encoding="utf-8")
        log.info("patch.diff found (%d B) — attempting patch -p1", len(original_diff))
        try:
            subprocess.run(
                ["patch", "-p1", "-d", str(post), "-i", str(patch_file)],
                check=True, capture_output=True, text=True,
            )
            log.info("patch applied — using diff between trees for DTE")
            original_diff = None  # trees differ now; let DTE compute delta itself
        except FileNotFoundError:
            log.warning("patch CLI not available — passing raw diff to DTE")
        except subprocess.CalledProcessError as exc:
            log.warning(
                "patch failed (%s) — passing raw patch.diff to DTE for delta extraction. stderr=%s",
                exc.returncode, exc.stderr.strip()[:200],
            )
    return pre, post, original_diff


_GH_COMMIT_RE = re.compile(
    r"github\.com/([^/]+)/([^/]+?)(?:\.git)?/commit/([0-9a-f]+)", re.IGNORECASE
)


def _fetch_pre_patch_from_commit(
    advisory: dict, patch_file: Path, pre_dir: Path
) -> bool:
    """Clone repo + checkout pre-patch JS file from fix_commit in advisory.

    Returns True if at least one JS file was written to ``pre_dir``.
    Requires git on PATH and network access (runs inside dev container).
    """
    fix_url = advisory.get("fix_commit", "")
    m = _GH_COMMIT_RE.search(fix_url)
    if not m:
        log.warning("fix_commit missing or not a GitHub URL — cannot fetch source")
        return False

    owner, repo, commit = m.group(1), m.group(2), m.group(3)

    # Identify which JS file the patch touches (first --- a/<path> in diff).
    rel_path: Optional[str] = None
    if patch_file.exists():
        for line in patch_file.read_text(encoding="utf-8").splitlines():
            mm = re.match(r"^--- a/(.+\.js)$", line)
            if mm:
                rel_path = mm.group(1)
                break

    if not rel_path:
        log.warning("could not determine JS file path from patch.diff")
        return False

    with tempfile.TemporaryDirectory(prefix="deltapov-clone-") as tmpclone:
        clone_dir = Path(tmpclone) / repo
        url = f"https://github.com/{owner}/{repo}.git"
        log.info("cloning %s for pre-patch source", url)
        try:
            subprocess.run(
                ["git", "clone", "--quiet", "--depth=2", url, str(clone_dir)],
                check=True, capture_output=True, text=True,
            )
            # --depth=2 so the commit's PARENT is fetched too: pre-patch source
            # is read via `git show <commit>^:...`, which needs <commit>^ present.
            # A depth-less single-commit fetch leaves <commit>^ unresolvable
            # ("invalid object name '<sha>^'") and drops the case.
            subprocess.run(
                ["git", "fetch", "--quiet", "--depth=2", "origin", commit],
                cwd=clone_dir, check=False, capture_output=True,
            )
            res = subprocess.run(
                ["git", "show", f"{commit}^:{rel_path}"],
                cwd=clone_dir, check=True, capture_output=True, text=True,
            )
        except subprocess.CalledProcessError as exc:
            log.warning("git fetch failed: %s", exc.stderr.strip()[:200])
            return False

        filename = Path(rel_path).name
        (pre_dir / filename).write_text(res.stdout, encoding="utf-8")
        log.info("fetched pre-patch source: %s (%d B)", filename, len(res.stdout))
        return True


def _persist(artifacts_dir: Path, name: str, content: str) -> None:
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    (artifacts_dir / name).write_text(content, encoding="utf-8")


def _joern_timeout_verdict(
    *,
    cve_dir: Path,
    advisory: dict,
    exc: PathExtractionTimeout,
    recorder,
    artifacts_dir: Optional[Path],
) -> Verdict:
    """Build a synthetic Verdict for a Joern reachableByFlows timeout.

    DTE is the FIRST analytical step — without paths we cannot derive
    ``Σ, Π, Δ``, so the rest of the pipeline cannot run. We surface
    this as a distinct ``joern_timeout`` failure class so failure
    analysis can separate it from ``synthesis_no_trigger`` (which means
    "DTE succeeded but produced no exploitable Δ").
    """
    cwe = advisory.get("cwe") or "UNKNOWN"
    reason = f"joern path extraction timed out: {exc}"
    verdict = Verdict(
        cve_id=cve_dir.name,
        cwe=cwe,
        success=False,
        reason=reason,
        duration_s=0.0,
        timed_out=True,
        exit_code=-1,
        stdout_tail="",
        stderr_tail=str(exc),
        failure_class="joern_timeout",
    )
    recorder.record_step(
        "verdict",
        payload={
            "success": False,
            "failure_class": "joern_timeout",
            "reason": reason,
            "duration_s": 0.0,
            "exit_code": -1,
        },
    )
    if artifacts_dir is not None:
        _persist(Path(artifacts_dir), "verdict.json",
                 json.dumps(verdict.to_dict(), indent=2))
    recorder.finalise()
    return verdict


# Main entrypoint


_SENTINEL = object()


def _extract_signature_via_joern(cve_dir, advisory, recorder, artifacts_dir):
    """The Joern/DTE phase factored out of ``run_one``: materialise pre/post
    trees, run ``extract_signature`` (LLM-free), enrich advisory with patch
    context, persist CPG + source trees. Returns the TaintSignature. Records
    ``dte_timing``; on joern timeout it records the timing then RE-RAISES
    ``PathExtractionTimeout`` for ``run_one`` to convert to a verdict."""
    with tempfile.TemporaryDirectory(prefix="deltapov-orch-") as tmp:
        work = Path(tmp)
        pre, post, original_diff = _materialise_source_trees(cve_dir, work)

        joern = JoernCLI()
        # Time the entire DTE phase (joern parse + reachableByFlows queries +
        # Δ extraction). Surfaces in summary.json / history.jsonl and the
        # dashboard so the user can spot scalability cliffs (lodash 539 KB →
        # ~10-15 min) before they become joern_timeout verdicts.
        import time as _time
        dte_t0 = _time.monotonic()
        try:
            sig = extract_signature(
                pre_patch_dir=pre,
                post_patch_dir=post,
                advisory=advisory,
                diff_text=original_diff,
                joern=joern,
            )
        except PathExtractionTimeout as exc:
            dte_duration_s = _time.monotonic() - dte_t0
            log.warning("joern path extraction timed out for %s: %s (after %.1fs)",
                        cve_dir.name, exc, dte_duration_s)
            recorder.record_step(
                "dte_timing",
                payload={"dte_duration_s": round(dte_duration_s, 2),
                         "timed_out": True,
                         "joern_timeout_s": joern.timeout},
            )
            raise
        dte_duration_s = _time.monotonic() - dte_t0
        recorder.record_step(
            "dte_timing",
            payload={"dte_duration_s": round(dte_duration_s, 2),
                     "timed_out": False,
                     "joern_timeout_s": joern.timeout},
        )

        # Enrich advisory with a snippet of the pre-patch source around the
        # FIRST modified JS hunk. Inputs are strictly patch.diff + pre tree
        # (no oracle.json sink — that's ground truth reserved for the
        # validator). Falls back silently when patch.diff missing or no hunk.
        diff_for_context = original_diff
        if diff_for_context is None:
            patch_file = cve_dir / "patch.diff"
            if patch_file.exists():
                diff_for_context = patch_file.read_text(encoding="utf-8")
        patch_ctx = _extract_patch_context_snippet(pre, diff_for_context)
        if patch_ctx is not None:
            advisory["patch_context"] = patch_ctx
            recorder.record_step(
                "patch_context",
                payload={"file": patch_ctx["file"],
                         "hunk_range": patch_ctx["hunk_range"],
                         "snippet_start_line": patch_ctx["snippet_start_line"],
                         "snippet_bytes": len(patch_ctx["snippet"])},
                text=patch_ctx["snippet"],
                suffix=".js",
            )

        # Copy CPG bins + extracted pre/post source trees into the per-CVE
        # artifacts dir before TemporaryDirectory cleans up. Set
        # DELTAPOV_SCRUB_JOERN_CPG=1 to skip on space-constrained batch runs.
        if artifacts_dir is not None and not os.environ.get("DELTAPOV_SCRUB_JOERN_CPG"):
            cpg_keep = artifacts_dir / "_cpg"
            cpg_keep.mkdir(parents=True, exist_ok=True)
            for label, src in (("pre", pre / "_cpg_pre.bin"),
                               ("post", post / "_cpg_post.bin")):
                if src.exists():
                    dst = cpg_keep / f"_cpg_{label}.bin"
                    if dst.exists():
                        shutil.rmtree(dst) if dst.is_dir() else dst.unlink()
                    if src.is_dir():
                        shutil.copytree(src, dst)
                    else:
                        shutil.copy2(src, dst)

            src_keep = artifacts_dir / "_src"
            for label, tree in (("pre", pre), ("post", post)):
                dst = src_keep / label
                if dst.exists():
                    shutil.rmtree(dst)
                shutil.copytree(
                    tree, dst,
                    ignore=shutil.ignore_patterns(
                        "_cpg_*.bin", "_cpg_*.bin*",
                        ".git",
                        "node_modules",
                    ),
                )
        return sig


def run_one(
    cve_dir: Path,
    *,
    sandbox_runner: Optional[DockerRunner] = None,
    llm_concretizer=None,
    registry: StrategyRegistry = DEFAULT_REGISTRY,
    artifacts_dir: Optional[Path] = None,
    sandbox_package=_SENTINEL,
    recorder=None,
    package_introspection: Optional[dict] = None,
    llm_n_samples: int = 1,
    llm_temperature_schedule: Optional[list[float]] = None,
    backend: str = "z3",
    signature: Optional[TaintSignature] = None,
    advisory_override: Optional[dict] = None,
    reflect_callshape: bool = False,
    reflector: str = "rule",
    llm=None,
    callshape_cache_path=None,
) -> Verdict:
    """``sandbox_package`` overrides which npm package the sandbox installs.

    ``reflect_callshape`` / ``reflector`` / ``llm``: forwarded to the PBT branch so
    a server-start miss triggers ONE REFLECT round (call-shape adaptation) before
    any Z3 fallback. ``reflector`` in {"rule","llm"}; ``llm`` is a callable for the
    llm arm. Off by default.

    ``backend`` selects the IMPLEMENT mechanism. The 4-phase loop is identical
    across backends; only this stage branches:

    - ``"z3"`` (default) — Z3 constraint solving + LLM concretization.
    - ``"auto"`` — route by CLASS: strategies that declare ``pbt_primary``
      (prototype pollution / path traversal) go to the deterministic PBT generator;
      everything else (command injection) falls through to Z3+LLM. Use
      ``run_one_dispatch`` for this.
    - ``"pbt"`` — force the PBT backend (ablation). Errors if the matched
      strategy has no ``build_generator_spec``.

    Routing reads only the strategy's ``pbt_primary`` flag — fixed by the CWE class,
    never by an LLM decision, so the dispatch is deterministic. The Π count is
    recorded in the trace but does not affect the route.

    - default (sentinel): use ``sig.package`` from the advisory — the runner
      will ``npm install`` it before running the candidate. This requires a
      runner that allows network or a per-package pre-built image.
    - ``None``: skip ``npm install`` entirely (standalone JS witnesses, e.g.
      the pilot dataset where ``vulnerable.js`` is already self-contained).

    ``recorder``: optional 3-layer observability sink (see
    ``deltapov.observability.RunRecorder``). When omitted but
    ``artifacts_dir`` is supplied, an auto-recorder is created pointing at
    that directory. Pass an explicit ``NullRecorder`` to opt out entirely.
    """
    cve_dir = Path(cve_dir)
    if advisory_override is not None:
        advisory = dict(advisory_override)
    elif signature is not None:
        # Cached-sig batch: no dataset advisory.json needed — synthesise a minimal
        # advisory from the signature so downstream steps (introspection, records)
        # have package/cwe to work with.
        advisory = {"cve_id": signature.cve_id, "package": signature.package,
                    "vuln_type": signature.cwe or ""}
    else:
        advisory = _read_advisory(cve_dir)

    if recorder is None:
        recorder = (
            RunRecorder(cve_id=cve_dir.name, artifacts_dir=artifacts_dir)
            if artifacts_dir is not None
            else NullRecorder()
        )

    recorder.record_step(
        "advisory",
        payload={"cve_id": advisory.get("cve_id"), "package": advisory.get("package"),
                 "vuln_type": advisory.get("vuln_type")},
    )

    if signature is not None:
        # Cached-signature path (unified batch): skip Joern/DTE, use the
        # pre-extracted signature. Determinism is preserved — the signature was
        # produced by the same LLM-free DTE.
        sig = signature
        recorder.record_step(
            "dte_timing",
            payload={"dte_duration_s": 0.0, "timed_out": False, "cached": True},
        )
    else:
        try:
            sig = _extract_signature_via_joern(cve_dir, advisory, recorder, artifacts_dir)
        except PathExtractionTimeout as exc:
            return _joern_timeout_verdict(
                cve_dir=cve_dir,
                advisory=advisory,
                exc=exc,
                recorder=recorder,
                artifacts_dir=artifacts_dir,
            )

    sig_dict = _signature_to_dict(sig)
    recorder.record_step(
        "dte",
        payload={
            "cwe": sig.cwe,
            "sigma_count": len(sig.sigma),
            "pi_count": len(sig.pi),
            "delta_count": len(sig.delta),
            "signature": sig_dict,
        },
    )

    strategy = _pick_strategy(sig, registry)
    recorder.record_step(
        "strategy",
        payload={"cwe": strategy.cwe(), "name": type(strategy).__name__},
    )

    # --- IMPLEMENT dispatch: signature picks the backend ---------------------
    # Route by CLASS, not Π: a pbt_primary strategy (prototype pollution / path
    # traversal) is structural and goes to the deterministic PBT generator regardless
    # of whether Joern recovered a source->sink path. Command injection is not
    # ``pbt_primary``, so auto routing sends it to Z3+LLM.
    # ``backend`` overrides the auto decision for ablation; the choice
    # and the Π count are recorded so a route stays legible in the trace.
    structural = (
        getattr(strategy, "pbt_primary", False)
        and hasattr(strategy, "build_generator_spec")
    )
    if backend == "auto":
        use_pbt, reason = structural, ("structural (pbt_primary strategy)"
                                       if structural else "transformational / no PBT backend")
    elif backend == "pbt":
        use_pbt, reason = True, "forced (ablation)"
    elif backend == "z3":
        use_pbt, reason = False, "forced (ablation)"
    else:
        raise OrchestratorError(f"unknown backend {backend!r} (expected z3|pbt|auto)")

    recorder.record_step(
        "dispatch",
        payload={"backend": "pbt" if use_pbt else "z3", "mode": backend,
                 "pi_count": len(sig.pi),
                 "pbt_primary": bool(getattr(strategy, "pbt_primary", False)),
                 "reason": reason},
    )

    pbt_fallback_reason = None  # set when auto-PBT finds no witness and we retry on Z3
    if use_pbt:
        if not hasattr(strategy, "build_generator_spec"):
            raise OrchestratorError(
                f"backend={backend!r} routed to PBT but {type(strategy).__name__} "
                "has no build_generator_spec"
            )
        pbt_runner = sandbox_runner or DockerRunner()
        pbt_pkg = sig.package if sandbox_package is _SENTINEL else sandbox_package
        pbt_spec = strategy.build_generator_spec(sig, introspection=package_introspection)
        pbt_verdict = _pbt_execute_spec(
            sig, strategy, pbt_spec,
            runner=pbt_runner, package=pbt_pkg, drift_check=True,
        )
        # REFLECT (call-shape): a server-start miss adapts the start-shape and
        # re-runs ONCE before any Z3 fallback — the agentic step lives here too.
        if reflect_callshape:
            pbt_verdict, pbt_spec = _pbt_reflect(
                sig, strategy, pbt_spec, pbt_verdict,
                runner=pbt_runner, package=pbt_pkg, drift_check=True,
                reflector=reflector, llm=llm, recorder=recorder,
                callshape_cache_path=callshape_cache_path)
        # PBT-first, Z3-fallback (auto only): a confirmed witness wins; a forced
        # backend="pbt" run returns whatever PBT got (ablation, no fallback). In
        # auto mode a non-confirm (no_witness / harness shape gap) falls through
        # to the Z3+LLM path — the case stays attributable to whichever backend
        # actually confirmed it (history gets a pbt row AND a z3 row).
        if pbt_verdict.success or backend == "pbt":
            _pbt_finalise(recorder, sig, pbt_spec, pbt_verdict)
            return pbt_verdict
        pbt_fallback_reason = pbt_verdict.extra.get("reason_code")
        recorder.record_step("dispatch_fallback", payload={
            "from": "pbt", "to": "z3",
            "pbt_reason_code": pbt_fallback_reason,
            "pbt_failure_class": pbt_verdict.failure_class,
        })
        # fall through (PBT not finalised here; the Z3 path finalises at the end)
    # ------------------------------------------------------------------------

    smt2 = build_smt2(sig, strategy)
    recorder.record_step("constraints", text=smt2, suffix=".smt2")

    solve = solve_smt2(smt2)
    model = solve.model if solve.sat else {}
    recorder.record_step(
        "z3",
        payload={"sat": bool(solve.sat), "status": solve.status,
                 "model": model, "model_size": len(model)},
    )

    # Pass introspection to the strategy so Stage-C template can branch on
    # package shape (cli vs library). Strategies
    # that don't override accept ``introspection=None`` and ignore it.
    template = strategy.build_pov_template(sig, model, introspection=package_introspection)
    recorder.record_step("template", text=template, suffix=".js")

    runner = sandbox_runner or DockerRunner()
    pkg = sig.package if sandbox_package is _SENTINEL else sandbox_package

    if package_introspection:
        recorder.record_step("package_introspection", payload=package_introspection)

    # Best-of-N resample loop: each attempt independently
    # concretizes → sandboxes → checks oracle; first success wins, otherwise
    # the last verdict is returned. ``llm_n_samples`` defaults to 1
    # (no resampling). The schedule rises so attempt 1 is
    # deterministic (temp=0) and later attempts add diversity. Only the
    # ``synthesis_no_trigger`` failure_class triggers a resample — infra
    # errors, timeouts, missing modules are NOT retryable here (those are
    # validator-level signals, not synthesis problems).
    n_samples = max(1, llm_n_samples)
    schedule = list(llm_temperature_schedule or _default_temperature_schedule(n_samples))
    if len(schedule) < n_samples:
        # Pad with the final temperature so callers don't have to size it exactly.
        schedule = schedule + [schedule[-1]] * (n_samples - len(schedule))

    script = template
    sandbox_result: Optional[SandboxResult] = None
    verdict: Optional[Verdict] = None
    # Tracks failed attempts for iterative refinement — each entry feeds the
    # NEXT concretize() call so the model sees what it tried, what the
    # sandbox said, and why the oracle didn't fire. This changes what the
    # model is told; ``temperature_schedule`` above changes only its randomness.
    previous_attempts: list[dict] = []

    for attempt_idx in range(n_samples):
        attempt_num = attempt_idx + 1  # 1-based for human/log + filename tag
        attempt_temp = schedule[attempt_idx]
        script = template  # reset to template baseline on each attempt
        llm_failed = False
        llm_failure_msg = ""
        if llm_concretizer is not None:
            try:
                sinks = list(getattr(strategy, "candidate_sinks", []) or [])
                concretize_kwargs = dict(
                    recorder=recorder,
                    candidate_sinks=sinks,
                    package_introspection=package_introspection,
                    advisory_context=advisory,
                )
                # Pass temperature only if the concretizer accepts it — keeps
                # the MagicMock-based unit tests working without surgery.
                if _accepts_kwarg(llm_concretizer.concretize, "temperature"):
                    concretize_kwargs["temperature"] = attempt_temp
                # Pass refinement context once we have prior fails. Same
                # signature-check pattern as temperature so simple test mocks
                # don't break.
                if (previous_attempts
                        and _accepts_kwarg(llm_concretizer.concretize, "previous_attempts")):
                    # Snapshot — orchestrator keeps mutating ``previous_attempts``
                    # between iterations, but each call must see the state at
                    # CALL TIME (not the final state). Without a copy, MagicMock
                    # tests + any downstream consumer that retains the list
                    # would observe leaked future entries.
                    concretize_kwargs["previous_attempts"] = list(previous_attempts)
                # Pass resample_attempt so the concretizer tags llm_request /
                # llm_response artefact filenames with ``a{N}_`` — makes a
                # directory listing group attempts visually.
                if _accepts_kwarg(llm_concretizer.concretize, "resample_attempt"):
                    concretize_kwargs["resample_attempt"] = attempt_num
                result = llm_concretizer.concretize(
                    sig, model, template, **concretize_kwargs,
                )
                script = result.pov_code
            except Exception as exc:
                log.warning("LLM concretize failed (attempt %d): %s — skipping sandbox",
                            attempt_num, exc)
                recorder.record_step(
                    "llm_failed",
                    payload={"attempt": attempt_num, "error": str(exc)},
                    attempt=attempt_num,
                )
                llm_failed = True
                llm_failure_msg = str(exc)

        recorder.record_step(
            "sample_attempt",
            payload={"attempt": attempt_num, "n_samples": n_samples,
                     "temperature": attempt_temp, "llm_failed": llm_failed},
            attempt=attempt_num,
        )
        recorder.record_step(
            "script", text=script, suffix=".js", attempt=attempt_num,
        )
        recorder.record_step(
            "sandbox_request",
            payload={"image": getattr(runner, "image", "?"), "package": pkg,
                     "timeout_s": getattr(runner, "timeout", None),
                     "attempt": attempt_num},
            attempt=attempt_num,
        )
        if llm_failed:
            # The script still contains unresolved ``{{TRIGGER_CALL}}`` (or
            # similar) placeholders — running it would surface as a Node
            # SyntaxError and get mis-classified as ``validation_runtime_error``,
            # slandering a witness that never executed. Short-circuit with a
            # synthetic SandboxResult that oracle.classify_failure maps to
            # ``synthesis_llm_error``.
            sandbox_result = SandboxResult(
                stdout="",
                stderr=f"llm_error: {llm_failure_msg or 'concretizer failed'}",
                exit_code=-1,
                duration_s=0.0,
                timed_out=False,
            )
        else:
            try:
                sandbox_result = runner.run(script, package=pkg)
            except RunnerError as exc:
                log.warning("sandbox runner error (attempt %d): %s — infra failure",
                            attempt_num, exc)
                sandbox_result = SandboxResult(
                    stdout="",
                    stderr=f"runner_error: {exc}",
                    exit_code=-1,
                    duration_s=0.0,
                    timed_out=False,
                )
        # Tail the actual stdout/stderr so history.jsonl can answer
        # "did the marker appear?" without unzipping the per-batch archive.
        # 300 / 200 chars are enough to carry DELTAPOV_TRIGGERED + first
        # exception line; longer dumps live in the gitignored archive.
        _stdout = sandbox_result.stdout or ""
        _stderr = sandbox_result.stderr or ""
        _stdout_tail = _stdout[-300:] if len(_stdout) > 300 else _stdout
        _stderr_tail = _stderr[-200:] if len(_stderr) > 200 else _stderr
        recorder.record_step(
            "sandbox_result",
            payload={"exit_code": sandbox_result.exit_code,
                     "duration_s": round(sandbox_result.duration_s, 4),
                     "timed_out": sandbox_result.timed_out,
                     "stdout_bytes": len(_stdout),
                     "stderr_bytes": len(_stderr),
                     "stdout_tail": _stdout_tail,
                     "stderr_tail": _stderr_tail,
                     "attempt": attempt_num},
            attempt=attempt_num,
        )

        verdict = build_verdict(sig, strategy, sandbox_result)
        if verdict.success or verdict.failure_class not in _RETRYABLE_FAILURE_CLASSES:
            # Success → done. Non-retryable failure (timeout, missing module,
            # infra) → resampling would just repeat the same error, so stop.
            # Retryable failures (no_trigger + runtime_error) feed back into
            # the next attempt's prompt so the model can correct course.
            break

        # Record this attempt's witness so the next iteration's prompt can
        # show the model what was tried + what the sandbox said. Skip when
        # no further attempts remain, so only attempts the model was shown are
        # recorded. ``sandbox_stderr`` is critical for the runtime-
        # error class: it carries the TypeError / ReferenceError trace the
        # model needs to fix its mock object / fix typos / etc.
        if attempt_num < n_samples:
            previous_attempts.append({
                "attempt": attempt_num,
                "pov_code": script,
                "sandbox_stdout": sandbox_result.stdout or "",
                "sandbox_stderr": sandbox_result.stderr or "",
                "failure_class": verdict.failure_class,
            })

    assert verdict is not None and sandbox_result is not None  # loop runs ≥ 1×
    if pbt_fallback_reason is not None:
        # Attribution: this verdict came from the Z3 fallback after PBT
        # found no witness. The history/summary now show backend=z3_fallback so
        # eval never miscredits a Z3 confirm to the PBT backend.
        verdict.extra["dispatched_via"] = "pbt_then_z3"
        verdict.extra["pbt_reason_code"] = pbt_fallback_reason
        verdict.extra["backend"] = "z3_fallback"
    else:
        # Pure Z3+LLM route (transformational, or backend="z3"): tag it so eval/
        # batch attribution reads "z3", not an empty backend.
        verdict.extra.setdefault("dispatched_via", "z3")
        verdict.extra.setdefault("backend", "z3_llm")
    recorder.record_step(
        "verdict",
        payload={
            "success": verdict.success,
            "failure_class": verdict.failure_class,
            "reason": verdict.reason,
            "duration_s": round(verdict.duration_s, 4),
            "exit_code": verdict.exit_code,
            "dispatched_via": verdict.extra.get("dispatched_via", "z3"),
        },
    )

    # Legacy artefacts kept for backwards compatibility with existing tests
    # and downstream tooling that pre-dates the recorder.
    if artifacts_dir is not None:
        artifacts_dir = Path(artifacts_dir)
        _persist(artifacts_dir, "taint_signature.json",
                 json.dumps(sig_dict, indent=2))
        _persist(artifacts_dir, "constraints.smt2", smt2)
        _persist(artifacts_dir, "script.js", script)
        _persist(artifacts_dir, "verdict.json",
                 json.dumps(verdict.to_dict(), indent=2))

    # Drop the small committable per-CVE summary.json. Step files in the
    # same dir are gitignored — only summary.json travels with the repo.
    recorder.finalise()

    return verdict


def run_one_dispatch(cve_dir: Path, **kwargs) -> Verdict:
    """Single entry point that lets the signature choose the IMPLEMENT backend.

    Thin wrapper over :func:`run_one` with ``backend="auto"``: one PLAN/DTE
    extraction, then structural signatures (Π=∅) route to the PBT generator and
    transformational ones (Π≠∅) stay on Z3+LLM — sharing the same EXECUTE/oracle
    downstream. This is the "1 tool, 2 backends dispatched by Π" architecture;
    ``run_one(..., backend="z3"|"pbt")`` remains available for ablation.
    """
    kwargs.setdefault("backend", "auto")
    return run_one(cve_dir, **kwargs)


# Helpers


def _pick_strategy(sig: TaintSignature, registry: StrategyRegistry) -> PoVStrategy:
    if not sig.cwe:
        raise OrchestratorError(f"{sig.cve_id}: signature has no CWE — cannot dispatch")
    strategy = registry.for_cwe(sig.cwe)
    if strategy is None:
        raise OrchestratorError(
            f"{sig.cve_id}: no strategy registered for {sig.cwe}"
        )
    return strategy


def _default_temperature_schedule(n: int) -> list[float]:
    """Default LLM temperature schedule for ``n`` resample attempts.

    Attempt 1 stays at 0 (deterministic baseline); subsequent attempts rise so the model explores
    different payloads without sliding into nonsense.
    """
    if n <= 1:
        return [0.0]
    if n == 2:
        return [0.0, 0.6]
    # n >= 3: 0, 0.4, 0.8, …, capped at 1.0
    return [min(1.0, 0.4 * i) for i in range(n)]


def _accepts_kwarg(fn, name: str) -> bool:
    """Best-effort check whether ``fn`` accepts a keyword argument ``name``.

    Used so the orchestrator can pass ``temperature=`` to the real
    concretizer while still working against unit tests that hand it a
    MagicMock (which accepts anything but also returns nothing useful from
    ``inspect`` — fall back to True there).
    """
    import inspect
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return True
    params = sig.parameters
    if name in params:
        return True
    return any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())


def _signature_to_dict(sig: TaintSignature) -> dict:
    return {
        "cve_id": sig.cve_id,
        "cwe": sig.cwe,
        "package": sig.package,
        "sigma": list(sig.sigma),
        "pi": [list(p) for p in sig.pi],
        "delta": list(sig.delta),
        "not_san": list(sig.not_san),
        "function_hints": list(sig.function_hints),
        "patch_functions": list(sig.patch_functions),
        "diagnostics": sig.diagnostics,
    }


__all__ = ["run_one", "OrchestratorError"]
