"""Stopping-rule tests for the corrected deterministic call repair ``L_cs_rule_keep``.

No Docker: ``run_pbt_reflect`` and the shared layer function are replaced, so these check only
the default-first control flow and the count of Docker runs.
"""
from types import SimpleNamespace

import pytest

from scripts import ablation as A
from scripts.extra_runs_nov import call_repair_keep as K

CFG = {"pkg": "demo", "ver": "1.0.0", "api": "set", "invocation": "dotpath_set"}
SRV = {"pkg": "srv", "ver": "1.0.0", "call_shape": "http_server"}
SIG = SimpleNamespace(cwe="CWE-1321")


def _verdict(success, extra=None):
    return SimpleNamespace(success=success, extra=dict(extra or {}))


def _run(cfg):
    return K.run_callshape_keep("CVE-x", cfg, SIG, K.LAYER, rec=None, llm=None)


def _fake_dotpath(monkeypatch, win=None):
    """Confirm only the call matching ``win``; ``win=None`` confirms the default call, the one
    that carries no ``dotpath_arg_order``. Returns the list of calls made."""
    calls = []

    def fake(sig, strategy, *, introspection=None, **kw):
        calls.append(introspection)
        if win is None:
            return _verdict("dotpath_arg_order" not in introspection)
        return _verdict(all(introspection.get(k) == v for k, v in win.items()))

    monkeypatch.setattr(A, "run_pbt_reflect", fake)
    monkeypatch.setattr(A, "DockerRunner", lambda *a, **k: object())
    monkeypatch.setattr(A, "DEFAULT_REGISTRY", SimpleNamespace(for_cwe=lambda cwe: object()))
    return calls


def test_default_confirms_no_sweep(monkeypatch):
    calls = _fake_dotpath(monkeypatch)
    v = _run(CFG)
    assert v.success and len(calls) == 1
    assert v.extra == {"callshape_found": "default", "callshape_docker_runs": 1}


def test_default_misses_sweep_skips_default_shape(monkeypatch):
    order = ["path", "val", "obj"]
    calls = _fake_dotpath(monkeypatch, win={"api": "str", "dotpath_arg_order": order})
    v = _run(CFG)
    assert v.success
    assert v.extra["callshape_found"] == {"api": "str", "arg_order": order}
    assert v.extra["callshape_docker_runs"] == len(calls)
    assert calls[0] == A._intro(CFG)
    assert not any(c.get("api") == "set" and c.get("dotpath_arg_order") == ["obj", "path", "val"]
                   for c in calls)


def test_nothing_confirms_uses_the_whole_budget(monkeypatch):
    calls = _fake_dotpath(monkeypatch, win={"api": "__never__"})
    v = _run(CFG)
    grid = len(A._DOTPATH_API_CANDIDATES) * len(A._DOTPATH_ARG_ORDERS)
    assert not v.success and v.extra["callshape_found"] is None
    assert v.extra["callshape_docker_runs"] == len(calls) == 1 + (grid - 1)


@pytest.mark.parametrize("extra,found,runs", [({"reflect_rounds": 1}, "reflect", 2),
                                              ({}, "default", 1)])
def test_other_packages_reuse_the_shared_path(monkeypatch, extra, found, runs):
    monkeypatch.setattr(K, "_ORIG_LAYER", lambda *a: _verdict(True, extra))
    v = _run(SRV)
    assert v.extra["callshape_found"] == found
    assert v.extra["callshape_docker_runs"] == runs


def test_register_leaves_the_other_layers_alone(monkeypatch):
    before = {k: dict(v) for k, v in A.LAYERS.items()}
    monkeypatch.setattr(A, "LAYERS", {k: dict(v) for k, v in before.items()})
    monkeypatch.setattr(A, "run_callshape_layer", A.run_callshape_layer)
    monkeypatch.setattr(A, "run_case", A.run_case)
    K.register()
    added = A.LAYERS.pop(K.LAYER)
    assert A.LAYERS == before
    assert added == {"entry": "callshape", "reflector": "rule"}
    monkeypatch.setattr(K, "_ORIG_LAYER", lambda *a: "shared")
    assert A.run_callshape_layer("c", SRV, SIG, "L_cs_rule", None, None) == "shared"
