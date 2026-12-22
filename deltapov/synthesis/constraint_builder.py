"""Build SMT-LIB2 constraints from a TaintSignature plus an optional strategy.

The output is a string suitable for any SMT2-aware solver (Z3 first). Layout::

    (set-logic ALL)
    (declare-const <source_1> String)
    ...
    ; --- strategy-specific constraints ---
    <strategy.constraints(sig)>
    (check-sat)
    (get-model)

The generic part declares one ``String`` constant per Σ source. CWE-specific
shape constraints (e.g. ``key === '__proto__'``) come from the per-CWE
strategy; that is the seam where adaptive logic plugs in.
"""
from __future__ import annotations

import re
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from deltapov.dte.taint_signature import TaintSignature
    from deltapov.synthesis.strategies.base import PoVStrategy


_VALID_IDENT = re.compile(r"^[A-Za-z][A-Za-z0-9]*$")
_RESERVED = {"this", "self", "true", "false", "let", "const", "var"}


def _normalise_source_names(sigma: list[str]) -> list[str]:
    """Drop empty, reserved, or non-identifier names so SMT2 stays well-formed."""
    seen: set[str] = set()
    out: list[str] = []
    for name in sigma:
        if not name or name in _RESERVED:
            continue
        if not _VALID_IDENT.match(name):
            continue
        if name in seen:
            continue
        seen.add(name)
        out.append(name)
    return out


_DECL_RE = re.compile(r"\(declare-(?:const|fun)\s+([A-Za-z][A-Za-z0-9_]*)\b")


def build_smt2(sig: "TaintSignature", strategy: Optional["PoVStrategy"]) -> str:
    """Return an SMT-LIB2 document encoding the constraints to solve."""
    sources = _normalise_source_names(sig.sigma)

    strategy_block = ""
    declared_in_strategy: set[str] = set()
    if strategy is not None:
        strategy_block = strategy.constraints(sig).strip()
        declared_in_strategy = set(_DECL_RE.findall(strategy_block))

    lines: list[str] = ["(set-logic ALL)"]
    for src in sources:
        if src in declared_in_strategy:
            # Strategy already declared this name (with its preferred sort)
            continue
        lines.append(f"(declare-const {src} String)")

    if strategy_block:
        lines.append("; --- strategy-specific constraints ---")
        lines.append(strategy_block)

    lines.append("(check-sat)")
    lines.append("(get-model)")
    return "\n".join(lines) + "\n"
