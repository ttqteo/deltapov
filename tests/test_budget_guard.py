import pytest
from deltapov.observability.budget_guard import BudgetGuard, BudgetExceeded


def test_accumulates_cost_from_usage():
    g = BudgetGuard(limit_usd=1.0, price_in=0.0000001, price_out=0.0000002)
    g.charge(prompt_tokens=1000, completion_tokens=500)   # 1e-4 + 1e-4 = 2e-4
    assert round(g.spent_usd, 6) == 0.0002
    g.charge(prompt_tokens=1000, completion_tokens=500)
    assert round(g.spent_usd, 6) == 0.0004


def test_hard_stop_raises_when_over_limit():
    g = BudgetGuard(limit_usd=0.0003, price_in=0.0000001, price_out=0.0000002)
    g.charge(prompt_tokens=1000, completion_tokens=500)   # 0.0002, ok
    with pytest.raises(BudgetExceeded):
        g.charge(prompt_tokens=1000, completion_tokens=500)  # would hit 0.0004 > 0.0003


def test_check_before_call_is_noop_when_under():
    g = BudgetGuard(limit_usd=1.0, price_in=0.0, price_out=0.0)
    g.check()  # must not raise


def test_exactly_at_limit_does_not_raise():
    # Pins the strict '>' semantics: spending exactly limit_usd is allowed.
    # Guards against a silent regression if someone flips '>' to '>='.
    g = BudgetGuard(limit_usd=0.0002, price_in=0.0000001, price_out=0.0000002)
    g.charge(prompt_tokens=1000, completion_tokens=500)  # == 0.0002, must not raise
    assert round(g.spent_usd, 6) == 0.0002
