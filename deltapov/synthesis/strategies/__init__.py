"""Per-CWE PoV synthesis strategies.

Importing this package registers each concrete strategy with a default
``StrategyRegistry`` exposed as ``DEFAULT_REGISTRY`` for convenience.
"""
from __future__ import annotations

from .base import PoVStrategy, StrategyRegistry
from .command_inject import CommandInjectionStrategy
from .path_traversal import PathTraversalStrategy
from .proto_pollution import ProtoPollutionStrategy

__all__ = [
    "PoVStrategy",
    "StrategyRegistry",
    "ProtoPollutionStrategy",
    "CommandInjectionStrategy",
    "PathTraversalStrategy",
    "DEFAULT_REGISTRY",
]


def _build_default_registry() -> StrategyRegistry:
    reg = StrategyRegistry()
    reg.register(ProtoPollutionStrategy())
    # SecBench labels some shell-exec entries with CWE-77 (Command Injection —
    # generic) instead of CWE-78 (OS Command Injection); the synthesis recipe is
    # identical, so register the same strategy under both ids.
    reg.register(CommandInjectionStrategy(), aliases=["CWE-77"])
    reg.register(PathTraversalStrategy())
    return reg


DEFAULT_REGISTRY: StrategyRegistry = _build_default_registry()
