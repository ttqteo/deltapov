"""L_cs_rule_keep: the corrected deterministic call repair, with a default-first stopping rule.

The original control ``L_cs_rule`` sweeps the dot-path grid from scratch, so it can replace a
default call that already works with one the oracle rejects (7 of the 61 development
advisories). This layer runs the default call first and keeps it where it confirms.

Stopping rule (recorded per case in ``callshape_found`` and ``callshape_docker_runs``):

  1. Run the package's default call, i.e. the ``L0`` configuration. If it confirms under the
     authoritative oracle, keep it and stop.
  2. Dot-path packages only: on a miss, sweep the grid of ``L_cs_rule`` in its original order,
     skipping the shape that equals the default. The first shape that confirms wins.
  3. All other packages: ``run_one`` already runs the default first and reflects at most once
     on a server-start miss, so that path is reused unchanged.

Budget: at most ``1 + len(grid)`` Docker runs for a dot-path case, at most 2 for the others,
90 s each. Seed, image, oracle and timeout are those of ``L0``; no LLM is called.

``scripts/ablation.py`` is the code of the frozen runs and is left as it was. This module adds
the layer to it at run time, so the arm is driven by the same command line:

    python -m scripts.extra_runs_nov.call_repair_keep --eval --out-root results-rerun
    python -m scripts.extra_runs_nov.call_repair_keep --out-root results-rerun
    python -m scripts.extra_runs_nov.call_repair_keep --set a1_boundary --out-root results-rerun
"""
from __future__ import annotations

import sys

from scripts import ablation as A

LAYER = "L_cs_rule_keep"
_ORIG_LAYER = A.run_callshape_layer
_ORIG_CASE = A.run_case
_FOUND: dict[str, dict] = {}


def run_callshape_keep(cve_id, cfg, sig, layer, rec, llm):
    """Run one case under the default-first rule described in the module docstring."""
    if cfg.get("invocation") == "dotpath_set":
        strategy = A.DEFAULT_REGISTRY.for_cwe(str(sig.cwe))
        runner = A.DockerRunner(image=A._image(cfg), timeout_seconds=90)

        def attempt(intro):
            return A.run_pbt_reflect(
                sig, strategy, runner=runner, version=cfg["ver"],
                introspection=intro, sandbox_package=None,
                max_rounds=1, adjuster=lambda spec: [], drift_check=True, recorder=rec)

        # step 1: the default call, identical to the L0 dot-path run
        v = attempt(A._intro(cfg))
        docker_runs = 1
        if v.success:
            v.extra["callshape_found"] = "default"
            v.extra["callshape_docker_runs"] = docker_runs
            return v
        # step 2: sweep, skipping the shape that reproduces the default
        default_api = cfg.get("api", "")
        default_order = cfg.get("dotpath_arg_order") or ["obj", "path", "val"]
        last = v
        for api in A._DOTPATH_API_CANDIDATES:
            for order in A._DOTPATH_ARG_ORDERS:
                if api == default_api and order == default_order:
                    continue
                v = attempt({**A._intro(cfg), "api": api, "invocation": "dotpath_set",
                             "dotpath_arg_order": order})
                docker_runs += 1
                last = v
                if v.success:
                    v.extra["callshape_found"] = {"api": api, "arg_order": order}
                    v.extra["callshape_docker_runs"] = docker_runs
                    return v
        last.extra["callshape_found"] = None
        last.extra["callshape_docker_runs"] = docker_runs
        return last
    # step 3: run_one keeps the default already and reflects at most once on a miss
    v = _ORIG_LAYER(cve_id, cfg, sig, layer, rec, llm)
    reflected = int(bool((v.extra or {}).get("reflect_rounds")))
    v.extra["callshape_docker_runs"] = 1 + reflected
    v.extra["callshape_found"] = (
        ("reflect" if reflected else "default") if v.success else None)
    return v


def _layer(cve_id, cfg, sig, layer, rec, llm):
    if layer != LAYER:
        return _ORIG_LAYER(cve_id, cfg, sig, layer, rec, llm)
    v = run_callshape_keep(cve_id, cfg, sig, layer, rec, llm)
    _FOUND[cve_id] = {k: v.extra[k] for k in ("callshape_found", "callshape_docker_runs")}
    return v


def _case(cve_id, cfg, layer, repeat, llm):
    row = _ORIG_CASE(cve_id, cfg, layer, repeat, llm)
    row.update(_FOUND.pop(cve_id, {}))
    return row


def register() -> None:
    """Add the layer to ``scripts.ablation``. Every other layer behaves as before."""
    A.LAYERS[LAYER] = {"entry": "callshape", "reflector": "rule"}
    A.run_callshape_layer = _layer
    A.run_case = _case


def main() -> None:
    register()
    if "--layer" not in sys.argv:
        sys.argv[1:1] = ["--layer", LAYER]
    A.main()


if __name__ == "__main__":
    main()
