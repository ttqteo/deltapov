"""Verdict schema + oracle delegation."""
from __future__ import annotations

import json

import pytest

from deltapov.dte.taint_signature import TaintSignature
from deltapov.synthesis.strategies.proto_pollution import ProtoPollutionStrategy
from deltapov.synthesis.strategies.command_inject import CommandInjectionStrategy
from deltapov.validator.docker_runner import SandboxResult
from deltapov.validator.verdict import Verdict, build_verdict
from deltapov.validator.oracle import classify_failure, evaluate


# Verdict dataclass <-> JSON


def test_verdict_to_dict_roundtrip():
    v = Verdict(
        cve_id="CVE-2019-10744",
        cwe="CWE-1321",
        success=True,
        reason="oracle matched marker",
        duration_s=1.23,
        timed_out=False,
        exit_code=0,
        stdout_tail="DELTAPOV_TRIGGERED\n",
        stderr_tail="",
    )
    blob = json.loads(json.dumps(v.to_dict()))
    assert blob["cve_id"] == "CVE-2019-10744"
    assert blob["success"] is True
    assert blob["duration_s"] == 1.23


# Oracle: delegate to strategy + classify failures


def _sig(cve="CVE-X", cwe="CWE-1321", pkg="lodash"):
    return TaintSignature(
        cve_id=cve, cwe=cwe, package=pkg,
        sigma=[], pi=[], delta=[], not_san=[],
    )


def test_evaluate_success_delegates_to_strategy():
    sig = _sig()
    result = SandboxResult(
        stdout="DELTAPOV_TRIGGERED\n", stderr="",
        exit_code=0, duration_s=0.1, timed_out=False,
    )
    strategy = ProtoPollutionStrategy()
    verdict = evaluate(sig, strategy, result)
    assert verdict.success is True
    assert verdict.cwe == "CWE-1321"


def test_evaluate_failure_when_oracle_rejects():
    sig = _sig()
    result = SandboxResult(
        stdout="fail\n", stderr="",
        exit_code=0, duration_s=0.1, timed_out=False,
    )
    verdict = evaluate(sig, ProtoPollutionStrategy(), result)
    assert verdict.success is False
    assert "no marker" in verdict.reason.lower() or "oracle" in verdict.reason.lower()


def test_evaluate_timeout_marks_failure():
    sig = _sig()
    result = SandboxResult(
        stdout="", stderr="", exit_code=-1, duration_s=30.0, timed_out=True,
    )
    verdict = evaluate(sig, ProtoPollutionStrategy(), result)
    assert verdict.success is False
    assert verdict.timed_out is True
    assert "timeout" in verdict.reason.lower()


def test_evaluate_truncates_long_output():
    sig = _sig()
    huge = "x" * 10_000
    result = SandboxResult(
        stdout=huge, stderr=huge, exit_code=1, duration_s=0.1, timed_out=False,
    )
    verdict = evaluate(sig, CommandInjectionStrategy(), result)
    # Tails are bounded so the verdict JSON stays manageable on disk
    assert len(verdict.stdout_tail) < 5_000
    assert len(verdict.stderr_tail) < 5_000


# Failure taxonomy


def test_classify_failure_timeout():
    cls = classify_failure(
        SandboxResult(stdout="", stderr="", exit_code=-1, duration_s=30, timed_out=True)
    )
    assert cls == "validation_timeout"


def test_classify_failure_module_not_found():
    cls = classify_failure(
        SandboxResult(
            stdout="", stderr="Error: Cannot find module 'lodash'",
            exit_code=1, duration_s=0.5, timed_out=False,
        )
    )
    assert cls == "validation_module_missing"


def test_classify_failure_runtime_error():
    cls = classify_failure(
        SandboxResult(
            stdout="", stderr="TypeError: target.merge is not a function",
            exit_code=1, duration_s=0.5, timed_out=False,
        )
    )
    assert cls == "validation_runtime_error"


def test_classify_failure_silent_exit_zero():
    """Witness ran cleanly but produced no marker — strategy-level failure
    (likely Z3 model or LLM concretization picked wrong sink/key)."""
    cls = classify_failure(
        SandboxResult(
            stdout="some unrelated output\n", stderr="",
            exit_code=0, duration_s=0.5, timed_out=False,
        )
    )
    assert cls == "synthesis_no_trigger"


# build_verdict glue


def test_build_verdict_attaches_failure_class():
    sig = _sig()
    result = SandboxResult(
        stdout="", stderr="Error: Cannot find module 'lodash'",
        exit_code=1, duration_s=0.5, timed_out=False,
    )
    v = build_verdict(sig, ProtoPollutionStrategy(), result)
    assert v.success is False
    assert v.failure_class == "validation_module_missing"
