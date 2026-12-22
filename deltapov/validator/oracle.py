"""Oracle — turn a SandboxResult into a Verdict.

The actual success check is delegated to the per-CWE strategy's ``oracle``
method (each strategy owns its own success marker / output pattern). This
module wraps that call with timeout / runtime-error / module-missing
classification so the analysis can build a failure histogram.
"""
from __future__ import annotations

from deltapov.dte.taint_signature import TaintSignature
from deltapov.synthesis.strategies.base import PoVStrategy
from deltapov.validator.docker_runner import SandboxResult
from deltapov.validator.verdict import Verdict, _tail


# Failure taxonomy

_MODULE_MISSING_HINTS = (
    "Cannot find module",
    "MODULE_NOT_FOUND",
    "ENOENT: no such file or directory, open",
)


def classify_failure(result: SandboxResult) -> str:
    """Coarse failure category for the analysis report.

    Categories:
    - ``infra_runner_error`` — DockerRunner could not finish (daemon down,
      image build failure, post-timeout cleanup error). Surfaced as a
      synthetic SandboxResult with ``stderr`` starting with ``runner_error:``.
    - ``synthesis_llm_error`` — LLM concretizer failed (empty content, parse
      error, refusal). Surfaced as a synthetic SandboxResult with ``stderr``
      starting with ``llm_error:``. Distinct from ``synthesis_no_trigger``:
      the witness was never produced, so the sandbox was skipped entirely —
      classifying as runtime_error would slander a script that never ran.
    - ``validation_timeout`` — sandbox killed the run after the deadline
    - ``validation_module_missing`` — npm package wasn't installed in the image
    - ``validation_runtime_error`` — JS runtime error (TypeError, etc.)
    - ``synthesis_no_trigger`` — clean exit, no marker produced (template/model wrong)
    """
    stderr = result.stderr or ""

    if stderr.startswith("runner_error:"):
        return "infra_runner_error"

    if stderr.startswith("llm_error:"):
        return "synthesis_llm_error"

    if result.timed_out:
        return "validation_timeout"

    if any(hint in stderr for hint in _MODULE_MISSING_HINTS):
        return "validation_module_missing"

    if result.exit_code != 0 and stderr.strip():
        return "validation_runtime_error"

    return "synthesis_no_trigger"


# Main entry point


def evaluate(
    sig: TaintSignature,
    strategy: PoVStrategy,
    result: SandboxResult,
) -> Verdict:
    if result.timed_out:
        return Verdict(
            cve_id=sig.cve_id or "unknown",
            cwe=sig.cwe or strategy.cwe(),
            success=False,
            reason="sandbox timeout exceeded",
            duration_s=result.duration_s,
            timed_out=True,
            exit_code=result.exit_code,
            stdout_tail=_tail(result.stdout),
            stderr_tail=_tail(result.stderr),
            failure_class="validation_timeout",
        )

    combined_output = (result.stdout or "") + "\n" + (result.stderr or "")
    triggered = bool(strategy.oracle(combined_output))

    if triggered:
        return Verdict(
            cve_id=sig.cve_id or "unknown",
            cwe=sig.cwe or strategy.cwe(),
            success=True,
            reason="strategy oracle matched success marker",
            duration_s=result.duration_s,
            timed_out=False,
            exit_code=result.exit_code,
            stdout_tail=_tail(result.stdout),
            stderr_tail=_tail(result.stderr),
            failure_class=None,
        )

    return Verdict(
        cve_id=sig.cve_id or "unknown",
        cwe=sig.cwe or strategy.cwe(),
        success=False,
        reason="strategy oracle found no marker in output",
        duration_s=result.duration_s,
        timed_out=False,
        exit_code=result.exit_code,
        stdout_tail=_tail(result.stdout),
        stderr_tail=_tail(result.stderr),
        failure_class=classify_failure(result),
    )


__all__ = ["evaluate", "classify_failure"]
