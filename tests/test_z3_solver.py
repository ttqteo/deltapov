"""Tests for deltapov.synthesis.z3_solver.

These tests need the ``z3-solver`` package installed. They are skipped (not
failed) when it isn't, so the rest of the suite still runs.
"""
from __future__ import annotations

import importlib.util

import pytest

z3_available = importlib.util.find_spec("z3") is not None
pytestmark = pytest.mark.skipif(not z3_available, reason="z3-solver not installed")

# Imports below are gated by the skip above so they run only when z3 is present.
if z3_available:
    from deltapov.synthesis.z3_solver import SolveResult, solve_smt2


def test_simple_sat_returns_model():
    smt2 = (
        "(set-logic ALL)\n"
        "(declare-const x String)\n"
        "(assert (= x \"hello\"))\n"
        "(check-sat)\n"
        "(get-model)\n"
    )
    result = solve_smt2(smt2)
    assert isinstance(result, SolveResult)
    assert result.sat is True
    assert result.model.get("x") == "hello"


def test_unsat_returns_empty_model():
    smt2 = (
        "(set-logic ALL)\n"
        "(declare-const x String)\n"
        "(assert (= x \"a\"))\n"
        "(assert (= x \"b\"))\n"
        "(check-sat)\n"
    )
    result = solve_smt2(smt2)
    assert result.sat is False
    assert result.model == {}


def test_proto_pollution_style_constraints():
    smt2 = (
        "(set-logic ALL)\n"
        "(declare-const key String)\n"
        '(assert (or (= key "__proto__") (= key "constructor")))\n'
        "(check-sat)\n"
        "(get-model)\n"
    )
    result = solve_smt2(smt2)
    assert result.sat
    assert result.model["key"] in {"__proto__", "constructor"}


def test_multiple_variables():
    smt2 = (
        "(set-logic ALL)\n"
        "(declare-const a String)\n"
        "(declare-const b String)\n"
        '(assert (= a "foo"))\n'
        '(assert (= b "bar"))\n'
        "(check-sat)\n"
        "(get-model)\n"
    )
    result = solve_smt2(smt2)
    assert result.sat
    assert result.model == {"a": "foo", "b": "bar"}
