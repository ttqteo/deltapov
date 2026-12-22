"""Verdict — JSON-serialisable result of one CVE pipeline run.

Aggregates everything the analysis needs: the strategy
verdict (success/fail), the runtime budget consumed, and a failure
classification when relevant. Long ``stdout``/``stderr`` are tail-truncated so
``results/runs/<cve>/verdict.json`` stays under a few KB.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from deltapov.dte.taint_signature import TaintSignature
from deltapov.synthesis.strategies.base import PoVStrategy
from deltapov.validator.docker_runner import SandboxResult


_TAIL_BYTES = 4_000


def _tail(text: str, limit: int = _TAIL_BYTES) -> str:
    if len(text) <= limit:
        return text
    return "...[truncated]...\n" + text[-limit:]


@dataclass
class Verdict:
    cve_id: str
    cwe: str
    success: bool
    reason: str
    duration_s: float
    timed_out: bool
    exit_code: int
    stdout_tail: str
    stderr_tail: str
    failure_class: Optional[str] = None
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "cve_id": self.cve_id,
            "cwe": self.cwe,
            "success": self.success,
            "reason": self.reason,
            "duration_s": self.duration_s,
            "timed_out": self.timed_out,
            "exit_code": self.exit_code,
            "stdout_tail": self.stdout_tail,
            "stderr_tail": self.stderr_tail,
            "failure_class": self.failure_class,
            "extra": self.extra,
        }


def build_verdict(
    sig: TaintSignature,
    strategy: PoVStrategy,
    result: SandboxResult,
    extra: Optional[dict] = None,
) -> Verdict:
    """Late-bound import of evaluate avoids a cycle between oracle and verdict."""
    from deltapov.validator.oracle import evaluate

    v = evaluate(sig, strategy, result)
    if extra:
        v.extra.update(extra)
    return v


__all__ = ["Verdict", "build_verdict"]
