"""Tests for deltapov.synthesis.constraint_builder."""
from __future__ import annotations

import pytest

from deltapov.dte.path_diff import TaintPath
from deltapov.dte.taint_signature import TaintSignature
from deltapov.synthesis.constraint_builder import build_smt2
from deltapov.synthesis.strategies.base import PoVStrategy


class _FakeStrategy(PoVStrategy):
    cwe_id = "CWE-1321"

    def constraints(self, sig):
        return '(assert (or (= key "__proto__") (= key "constructor")))'

    def build_pov_template(self, sig, model):
        return ""

    def oracle(self, output):
        return False


def _sig(sigma=("source",), cwe="CWE-1321"):
    return TaintSignature(
        cve_id="CVE-X",
        cwe=cwe,
        package="lodash",
        sigma=list(sigma),
        pi=[TaintPath(("source", "merge", "target[key]"))],
        delta=["if (key === '__proto__') return"],
        not_san=["__proto__ guard"],
    )


def test_smt2_includes_logic_header():
    smt2 = build_smt2(_sig(), strategy=None)
    assert "(set-logic" in smt2
    assert "(check-sat)" in smt2
    assert "(get-model)" in smt2


def test_smt2_declares_one_const_per_source():
    sig = _sig(sigma=("a", "b", "c"))
    smt2 = build_smt2(sig, strategy=None)
    assert "(declare-const a String)" in smt2
    assert "(declare-const b String)" in smt2
    assert "(declare-const c String)" in smt2


def test_smt2_includes_strategy_constraints_when_provided():
    smt2 = build_smt2(_sig(), strategy=_FakeStrategy())
    assert "__proto__" in smt2
    assert "constructor" in smt2


def test_smt2_omits_strategy_block_when_none():
    smt2 = build_smt2(_sig(), strategy=None)
    assert "__proto__" not in smt2  # sig.delta lines must NOT be re-emitted
    # Generic part still present
    assert "(declare-const source String)" in smt2


def test_smt2_skips_invalid_sigma_names():
    """Joern sometimes returns synthetic names like _tmp_0; those aren't valid
    SMT identifiers and would either crash z3 or shadow real sources. The
    builder should normalise / drop them."""
    sig = _sig(sigma=("source", "_tmp_0", "this", ""))
    smt2 = build_smt2(sig, strategy=None)
    assert "(declare-const source String)" in smt2
    assert "_tmp_0" not in smt2
    assert "(declare-const this " not in smt2


def test_smt2_is_well_formed_parens_balanced():
    smt2 = build_smt2(_sig(), strategy=_FakeStrategy())
    assert smt2.count("(") == smt2.count(")"), "Unbalanced parentheses in SMT2"
