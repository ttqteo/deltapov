"""Tests for the PoVStrategy abstract base."""
from __future__ import annotations

import pytest

from deltapov.dte.taint_signature import TaintSignature
from deltapov.synthesis.strategies.base import PoVStrategy, StrategyRegistry


class _DummyStrategy(PoVStrategy):
    cwe_id = "CWE-XXX"

    def constraints(self, sig):
        return "(declare-const x String)"

    def build_pov_template(self, sig, model):
        return "// dummy"

    def oracle(self, output):
        return "PWNED" in output


def _sig() -> TaintSignature:
    return TaintSignature(cve_id=None, cwe="CWE-XXX", package="x")


def test_strategy_must_define_cwe_id():
    with pytest.raises(TypeError):
        # Cannot instantiate without overriding required pieces.
        PoVStrategy()


def test_dummy_strategy_returns_cwe():
    s = _DummyStrategy()
    assert s.cwe() == "CWE-XXX"


def test_dummy_strategy_oracle_recognises_marker():
    s = _DummyStrategy()
    assert s.oracle("...PWNED...")
    assert not s.oracle("nothing")


def test_strategy_registry_pick_by_cwe():
    registry = StrategyRegistry()
    registry.register(_DummyStrategy())

    chosen = registry.for_cwe("CWE-XXX")
    assert chosen is not None
    assert chosen.cwe() == "CWE-XXX"


def test_strategy_registry_returns_none_for_unknown_cwe():
    registry = StrategyRegistry()
    registry.register(_DummyStrategy())
    assert registry.for_cwe("CWE-9999") is None


def test_strategy_registry_rejects_duplicate_registration():
    registry = StrategyRegistry()
    registry.register(_DummyStrategy())
    with pytest.raises(ValueError):
        registry.register(_DummyStrategy())


def test_strategy_subclass_without_methods_cannot_instantiate():
    class Incomplete(PoVStrategy):
        cwe_id = "CWE-Y"

    with pytest.raises(TypeError):
        Incomplete()
