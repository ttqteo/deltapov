"""Metering guard for the repair-agent ablation: accumulate output/input token
cost across LLM calls, expose a running total, and hard-stop before the run can
exceed a self-set USD ceiling. Independent of the OpenRouter dashboard credit
limit (belt-and-suspenders). Pure — no network."""
from __future__ import annotations


class BudgetExceeded(RuntimeError):
    pass


class BudgetGuard:
    def __init__(self, *, limit_usd: float, price_in: float = 0.0,
                 price_out: float = 0.0):
        self.limit_usd = limit_usd
        self.price_in = price_in
        self.price_out = price_out
        self.spent_usd = 0.0
        self.calls = 0

    def check(self) -> None:
        if self.spent_usd > self.limit_usd:
            raise BudgetExceeded(f"{self.spent_usd:.4f} > {self.limit_usd:.4f} USD")

    def charge(self, *, prompt_tokens: int, completion_tokens: int) -> None:
        self.spent_usd += prompt_tokens * self.price_in + completion_tokens * self.price_out
        self.calls += 1
        self.check()
