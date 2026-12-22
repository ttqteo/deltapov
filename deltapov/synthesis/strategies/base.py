"""Abstract base + registry for per-CWE PoV synthesis strategies.

The design frames the contribution as *adaptive strategies per vulnerability
type*, not a single one-size-fits-all pipeline.
Each ``PoVStrategy`` subclass owns the CWE-specific knobs:

- ``constraints`` — extra SMT-LIB2 constraints to add on top of generic taint
  constraints (e.g. for CWE-1321, the dangerous key must be ``__proto__`` or
  ``constructor``).
- ``build_pov_template`` — JS code template using the Z3 model.
- ``oracle`` — what counts as a successful trigger in sandbox output.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, ClassVar

if TYPE_CHECKING:
    from deltapov.dte.taint_signature import TaintSignature


class PoVStrategy(ABC):
    """Per-CWE recipe for synthesising and validating a PoV."""

    cwe_id: ClassVar[str] = ""

    # Declares which IMPLEMENT backend this CWE's class belongs to. The
    # dispatcher (``orchestrator.run_one`` with ``backend="auto"``) routes a
    # signature to the PBT generator only when its strategy sets this True AND
    # the signature is structural (Π=∅). Transformational CWEs (Π≠∅, e.g.
    # command injection) leave it False and stay on the Z3+LLM backend, where
    # value-level constraint solving actually does work. This is the code-level
    # form of the structural-vs-transformational split: the
    # signature drives the backend, not a per-run LLM choice.
    pbt_primary: ClassVar[bool] = False

    def __init__(self):
        # Concrete subclasses must declare a CWE id.
        if not self.cwe_id:
            raise TypeError(f"{type(self).__name__} must set class attribute `cwe_id`")

    def cwe(self) -> str:
        return self.cwe_id

    @abstractmethod
    def constraints(self, sig: "TaintSignature") -> str:
        """Return extra SMT-LIB2 constraints for this CWE."""

    @abstractmethod
    def build_pov_template(
        self,
        sig: "TaintSignature",
        model: dict,
        introspection: dict | None = None,
    ) -> str:
        """Return a JS source template for the candidate PoV.

        ``introspection`` carries ``PackageIntrospection.to_dict()`` from the
        sandbox image probe — used by strategies that need to pick a template
        variant based on package surface (``shape``: ``"cli"`` vs ``"library"``).
        Optional with a ``None`` default so subclasses that ignore shape stay
        signature-compatible.
        """

    @abstractmethod
    def oracle(self, sandbox_output: str) -> bool:
        """Return True when ``sandbox_output`` indicates the PoV triggered the bug."""


class StrategyRegistry:
    """Maps CWE id → strategy instance. Strategies may register themselves at
    import time so the orchestrator can dispatch by signature.cwe."""

    def __init__(self):
        self._strategies: dict[str, PoVStrategy] = {}

    def register(self, strategy: PoVStrategy, aliases: list[str] | None = None) -> None:
        """Register ``strategy`` under its declared ``cwe_id`` plus optional
        aliases. Aliases let one strategy serve multiple sibling CWE ids — e.g.
        ``CommandInjectionStrategy`` (CWE-78) handles SecBench entries labelled
        with the broader CWE-77 (Command Injection — generic).
        """
        primary = strategy.cwe()
        for cwe in [primary, *(aliases or [])]:
            if cwe in self._strategies:
                raise ValueError(f"Strategy already registered for {cwe}")
            self._strategies[cwe] = strategy

    def for_cwe(self, cwe: str) -> PoVStrategy | None:
        return self._strategies.get(cwe)

    def all(self) -> list[PoVStrategy]:
        return list(self._strategies.values())
