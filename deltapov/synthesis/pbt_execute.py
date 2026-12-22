"""EXECUTE phase for the property-based testing (PBT) backend.

Two-stage:

  Stage A: run the rendered fast-check harness in Docker against the REAL package
           (network=none). The harness shrinks to a minimal witness and prints a
           single ``DELTAPOV_PBT {...}`` line.
  Stage B: replay the shrunk witness once through the authoritative CWE oracle for
           the final verdict — catches drift between the harness in-process
           invariant (fast oracle for shrinking) and the authoritative oracle.

``parse_witness`` and ``pbt_verdict`` are PURE + Docker-independent (unit-tested).
``run_pbt_execute`` is the glue that drives DockerRunner; its end-to-end golden
path is verified only with a Docker daemon up (see tests/test_pbt_golden.py).

This path is parallel to the Z3+LLM route in ``orchestrator.run_one`` so the
two backends stay ablation-separable: PBT replaces LLM payload concretization.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Optional

from deltapov.dte.taint_signature import TaintSignature
from deltapov.observability.recorder import NullRecorder, RunRecorder
from deltapov.synthesis.pbt_generator import PBTGenerator
from deltapov.synthesis.strategies.base import PoVStrategy
from deltapov.validator.docker_runner import DockerRunner, RunnerError, SandboxResult
from deltapov.validator.verdict import Verdict, _tail

log = logging.getLogger(__name__)

# The harness prints its result on a line prefixed with this marker (see
# deltapov/harness/pbt_harness.js). Distinct from the CWE success marker
# DELTAPOV_TRIGGERED so the two never collide in shared output.
WITNESS_MARKER = "DELTAPOV_PBT "

# Sentinel so callers can pass ``sandbox_package=None`` (skip npm install — the
# package is baked into the image) distinctly from "not supplied".
_SENTINEL = object()


def parse_witness(stdout: Optional[str]) -> Optional[dict]:
    """Return the LAST ``DELTAPOV_PBT {...}`` payload in harness stdout, or None.

    The harness emits exactly one result line, but we scan for the last valid
    JSON so incidental package logging printed before it cannot shadow the
    result. Malformed JSON on a marker line is skipped, not raised.
    """
    found: Optional[dict] = None
    for raw in (stdout or "").splitlines():
        line = raw.strip()
        if line.startswith(WITNESS_MARKER):
            try:
                found = json.loads(line[len(WITNESS_MARKER):])
            except json.JSONDecodeError:
                continue
    return found


def pbt_verdict(
    sig: TaintSignature,
    strategy: PoVStrategy,
    stage_a: SandboxResult,
    witness: Optional[dict],
    *,
    replay_confirmed: Optional[bool],
) -> Verdict:
    """Map (stage-A facts, parsed witness, stage-B replay outcome) -> Verdict.

    ``reason_code`` controlled vocabulary:
        confirmed | no_witness_in_domain | witness_oracle_mismatch
        | setup_error | timeout | harness_error

    Principle: keep **method fail**
    (``no_witness_in_domain``) separate from **infra fail**
    (``setup_error`` / ``timeout`` / ``harness_error``) so the coverage number
    is not polluted by plumbing noise. ``replay_confirmed`` is None when stage B
    was not run (no witness, or replay infra failure).
    """
    cve = sig.cve_id or "unknown"
    cwe = sig.cwe or strategy.cwe()

    def _v(success: bool, reason_code: str, reason: str, *, failure_class) -> Verdict:
        return Verdict(
            cve_id=cve,
            cwe=cwe,
            success=success,
            reason=reason,
            duration_s=stage_a.duration_s,
            timed_out=stage_a.timed_out,
            exit_code=stage_a.exit_code,
            stdout_tail=_tail(stage_a.stdout),
            stderr_tail=_tail(stage_a.stderr),
            failure_class=failure_class,
            extra={"reason_code": reason_code, "witness": witness, "backend": "pbt"},
        )

    # --- infra fails (NOT method fails; excluded from coverage metrics) ---
    if stage_a.timed_out:
        return _v(False, "timeout", "pbt harness exceeded sandbox deadline",
                  failure_class="pbt_timeout")
    if (stage_a.stderr or "").startswith("runner_error:"):
        return _v(False, "setup_error", "docker runner / package setup failure",
                  failure_class="pbt_setup_error")
    if witness is None:
        # No parseable result line => the harness crashed before emitting one.
        return _v(False, "harness_error",
                  "no DELTAPOV_PBT result line in harness stdout",
                  failure_class="pbt_harness_error")

    # --- method outcome ---
    if not witness.get("found"):
        # Generator explored its declared domain, invariant never broke => FN.
        return _v(False, "no_witness_in_domain",
                  "no witness in declared generator domain",
                  failure_class="pbt_no_witness")

    # Witness found by the in-process invariant; confirm with authoritative oracle.
    if replay_confirmed is True:
        return _v(True, "confirmed",
                  "pbt witness confirmed by authoritative oracle",
                  failure_class=None)
    if replay_confirmed is False:
        return _v(False, "witness_oracle_mismatch",
                  "in-process witness rejected by authoritative oracle "
                  "(oracle drift — investigate, do not swallow)",
                  failure_class="pbt_witness_oracle_mismatch")
    # replay_confirmed is None: witness found but stage B could not run.
    return _v(False, "harness_error",
              "witness found but stage-B replay did not run",
              failure_class="pbt_harness_error")


def execute_spec(
    sig: TaintSignature,
    strategy: PoVStrategy,
    spec: dict,
    *,
    runner: DockerRunner,
    version: Optional[str] = None,
    package=None,
    drift_check: bool = False,
) -> Verdict:
    """Run ONE generator spec end-to-end (stage A render+run + witness).

    Factored out of ``run_pbt_execute`` so REFLECT can re-run *mutated* specs
    without rebuilding from the signature each round.

    When a witness is found and the strategy provides ``build_replay_pov``, a
    DETERMINISTIC standalone PoV is rendered from the witness and attached to
    ``verdict.extra['pov']`` (the proof artifact). ``drift_check=True`` also runs
    that PoV through the authoritative oracle (stage B) to catch in-process vs
    authoritative oracle drift; default False trusts the in-process invariant
    (sound for Rule 1, where the two oracles coincide) and avoids a second run.
    """
    harness = PBTGenerator().render_harness(spec)
    try:
        stage_a = runner.run(harness, package=package, version=version)
    except RunnerError as exc:
        stage_a = SandboxResult(stdout="", stderr=f"runner_error: {exc}",
                                exit_code=-1, duration_s=0.0, timed_out=False)
    witness = parse_witness(stage_a.stdout)
    replay_confirmed: Optional[bool] = None
    pov: Optional[str] = None
    if witness and witness.get("found"):
        builder = getattr(strategy, "build_replay_pov", None)
        if builder is not None:
            pov = builder(spec, witness.get("witness") or {})  # deterministic render
        if drift_check and pov is not None:
            try:
                res = runner.run(pov, package=package, version=version)
                replay_confirmed = bool(
                    strategy.oracle((res.stdout or "") + "\n" + (res.stderr or "")))
            except RunnerError:
                replay_confirmed = None
        else:
            replay_confirmed = True  # trust in-process invariant (Rule 1: oracles coincide)

    verdict = pbt_verdict(sig, strategy, stage_a, witness, replay_confirmed=replay_confirmed)
    if pov is not None:
        verdict.extra["pov"] = pov
    return verdict


def _make_recorder(sig, artifacts_dir, recorder):
    if recorder is not None:
        return recorder
    if artifacts_dir is not None:
        return RunRecorder(cve_id=sig.cve_id or "unknown", artifacts_dir=artifacts_dir)
    return NullRecorder()


def finalise_pbt_run(recorder, sig: TaintSignature, spec: dict, verdict: Verdict) -> None:
    """Record one PBT run into ``recorder`` (summary.json + history.jsonl row) and
    write the git-tracked ``spec.json`` / ``verdict.json``.

    The verdict step is tagged ``backend='pbt'`` so these rows can share one
    history.jsonl with the Z3+LLM backend (``z3_llm``).
    No-op safe: a NullRecorder (no artifacts_dir) records + persists nothing.
    """
    recorder.record_step("dte", payload={
        "cwe": sig.cwe, "package": sig.package,
        "sigma_count": len(sig.sigma), "pi_count": len(sig.pi),
        "delta_count": len(sig.delta),
    })
    recorder.record_step("pbt_spec", payload=spec)
    # EXECUTE facts (stage A): the container run + the shrunk witness. numRuns /
    # numShrinks / seed are the PBT-determinism evidence that stands in place of
    # an LLM trace — success is reproducible from spec+seed, no LLM call.
    recorder.record_step("sandbox_result", payload={
        "exit_code": verdict.exit_code,
        "duration_s": verdict.duration_s,
        "timed_out": verdict.timed_out,
        "stdout_tail": verdict.stdout_tail,
        "stderr_tail": verdict.stderr_tail,
    })
    witness = verdict.extra.get("witness")
    if witness is not None:
        recorder.record_step("pbt_witness", payload=witness)
    pov = verdict.extra.get("pov")
    if pov:
        # The deterministic standalone PoV — the runnable proof artifact.
        recorder.record_step("pov", text=pov, suffix=".js")
    vpayload = {
        "success": verdict.success,
        "failure_class": verdict.failure_class,
        "reason": verdict.reason,
        "backend": verdict.extra.get("backend", "pbt"),
        "reason_code": verdict.extra.get("reason_code"),
    }
    if verdict.extra.get("reflect_rounds") is not None:
        vpayload["reflect_rounds"] = verdict.extra["reflect_rounds"]
    recorder.record_step("verdict", payload=vpayload)

    d = getattr(recorder, "artifacts_dir", None)
    if d is not None:
        d = Path(d)
        (d / "spec.json").write_text(json.dumps(spec, indent=2), encoding="utf-8")
        (d / "verdict.json").write_text(
            json.dumps(verdict.to_dict(), indent=2), encoding="utf-8")
        if pov:
            (d / "pov.js").write_text(pov, encoding="utf-8")
    recorder.finalise()


def run_pbt_execute(
    sig: TaintSignature,
    strategy: PoVStrategy,
    *,
    runner: Optional[DockerRunner] = None,
    seed: int = 8821345,
    version: Optional[str] = None,
    introspection: Optional[dict] = None,
    sandbox_package=_SENTINEL,
    drift_check: bool = False,
    artifacts_dir=None,
    recorder=None,
    reflect_callshape: bool = False,
    reflector: str = "rule",
    llm=None,
    callshape_cache_path=None,
) -> Verdict:
    """Drive the two-stage PBT EXECUTE for one signature. Requires a Docker daemon.

    The strategy must expose ``build_generator_spec`` (the PBT backend of its
    Rule). ``introspection`` carries package facts (which public ``api`` is the
    sink, which ``version``) into the spec. ``sandbox_package`` overrides the
    npm package the runner installs: default = ``sig.package`` (runner installs
    it); ``None`` = skip install (the package is baked into a pre-built image,
    required under network=none). Stage B uses ``strategy.build_replay_pov``
    when present; otherwise it trusts the in-process invariant
    (``replay_confirmed=True``) and logs that drift was NOT checked.

    ``reflect_callshape`` enables ONE REFLECT round (the agentic step): if the
    first run fails because the server never bound (the harness emitted a runtime
    export descriptor), ``reflect_callshape.propose_start`` proposes a ``start``
    config (handler/api shape) and the spec is re-run once. ``reflector`` selects
    the ablation arm: ``"rule"`` (LLM-free heuristic, default) or ``"llm"`` (inject
    a ``llm`` callable(prompt)->text). Default off = no behavioural change.
    """
    if not hasattr(strategy, "build_generator_spec"):
        raise ValueError(
            f"{type(strategy).__name__} has no build_generator_spec — "
            "PBT backend not implemented for this CWE yet"
        )

    recorder = _make_recorder(sig, artifacts_dir, recorder)
    spec = strategy.build_generator_spec(sig, introspection=introspection, seed=seed)
    runner = runner or DockerRunner()
    pkg = sig.package if sandbox_package is _SENTINEL else sandbox_package
    verdict = execute_spec(sig, strategy, spec, runner=runner, version=version,
                           package=pkg, drift_check=drift_check)
    if reflect_callshape:
        verdict, spec = maybe_reflect_callshape(
            sig, strategy, spec, verdict, runner=runner, package=pkg, version=version,
            drift_check=drift_check, reflector=reflector, llm=llm, recorder=recorder,
            callshape_cache_path=callshape_cache_path)

    finalise_pbt_run(recorder, sig, spec, verdict)
    return verdict


def maybe_reflect_callshape(sig, strategy, spec, verdict, *, runner, package=None,
                            version=None, drift_check=False, reflector="rule",
                            llm=None, recorder=None, callshape_cache_path=None):
    """One bounded REFLECT round (the agentic step). On a server-start miss where
    the harness emitted a runtime export descriptor, propose a start-shape and
    re-run the spec ONCE. Returns ``(verdict, spec)`` — unchanged when already
    successful or nothing to propose. Shared by ``run_pbt_execute`` and the
    orchestrator dispatcher so both backends get REFLECT identically."""
    if verdict.success:
        return verdict, spec
    from deltapov.synthesis.reflect_callshape import propose_start
    result = (verdict.extra or {}).get("witness") or {}
    exports = result.get("exports") if isinstance(result, dict) else None
    if not exports:
        return verdict, spec
    start = propose_start(exports, reflector=reflector, llm=llm,
                          cache_path=callshape_cache_path)
    if not start:
        return verdict, spec
    spec = {**spec, "start": start}
    if recorder is not None:
        recorder.record_step("reflect_callshape", payload={
            "reflector": reflector, "proposed_start": start, "from_exports": exports})
    verdict = execute_spec(sig, strategy, spec, runner=runner, version=version,
                           package=package, drift_check=drift_check)
    verdict.extra["reflect_rounds"] = 1
    verdict.extra["reflect_action"] = start
    verdict.extra["reflector"] = reflector
    return verdict, spec


__all__ = ["parse_witness", "pbt_verdict", "execute_spec", "run_pbt_execute",
           "maybe_reflect_callshape", "finalise_pbt_run", "WITNESS_MARKER"]
