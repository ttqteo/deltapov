"""Thin Z3 wrapper that consumes an SMT-LIB2 string and returns a model dict.

The model returned is a plain ``{varname: value}`` mapping so downstream code
(the per-CWE strategy + LLM concretizer) doesn't need to know Z3's API.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import z3


@dataclass
class SolveResult:
    """Outcome of solving an SMT2 document.

    ``sat`` stays a bool for backward compatibility (callers that only branch
    on "is there a model"). ``status`` is the tri-state z3 verdict
    (``"sat"`` | ``"unsat"`` | ``"unknown"``) — needed because *unsat* and
    *unknown* mean different things to the pipeline: ``unsat`` is a
    patch-completeness signal (no payload satisfies the patched constraints),
    while ``unknown`` is z3 giving up (e.g. unbounded string fixpoints).
    """

    sat: bool
    model: dict[str, str] = field(default_factory=dict)
    status: str = "unknown"


def solve_smt2(smt2_text: str) -> SolveResult:
    """Parse + solve an SMT-LIB2 document.

    Returns ``SolveResult(sat=False, status="unsat"|"unknown")`` if z3 reports
    unsat or unknown. Otherwise returns ``sat=True`` plus a ``{name: value}``
    model dict where string values have their surrounding quotes stripped for
    ergonomic use in JS code templates.
    """
    solver = z3.Solver()
    # parse_smt2_string is the top-level helper that accepts the full document
    # including (declare-const ...), (assert ...), etc.
    constraints = z3.parse_smt2_string(smt2_text)
    solver.add(constraints)

    check = solver.check()
    if check != z3.sat:
        # z3.unsat / z3.unknown both stringify to the SMT-LIB status word.
        return SolveResult(sat=False, status=str(check))

    z3_model = solver.model()
    out: dict[str, str] = {}
    for decl in z3_model.decls():
        value = z3_model[decl]
        # Strings come back with surrounding double-quotes; strip them.
        text = str(value)
        if text.startswith('"') and text.endswith('"'):
            text = text[1:-1]
        out[decl.name()] = text
    return SolveResult(sat=True, model=out, status="sat")
