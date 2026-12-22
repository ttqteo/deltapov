"""Per-layer ablation harness over the 28-case pilot.

REFLECT has two independent levers; each ablation layer toggles exactly one from
the shared L0 baseline (property, oracle, call-shape and PRNG seed otherwise
fixed) — clean ablation:

  L0         = deterministic floor: base spec, no reflect, 0 LLM.
  -- domain-reflect lever (widen the input domain), via run_pbt_reflect --
  L_dom_rule = + rule domain widen (reflect_adjustments). 0 LLM.
  L_dom_llm  = + LLM domain widen (make_llm_adjuster). Tokens cached -> replayable.
  -- call-shape-reflect lever (adapt how the package is invoked), via run_one --
  L_cs_rule  = + rule call-shape adaptation. 0 LLM.
  L_cs_llm   = + LLM call-shape adaptation.

Verdicts use the authoritative oracle (drift_check=True) on BOTH entries: a
witness counts only if a standalone replay PoV re-triggers it under the strict
oracle. Structural classes (CWE-1321, CWE-22) run through the PBT generator.
Command injection (CWE-77/78) has no small fixed set of trigger values; it is
exercised ONLY by the repair arms L_repair (feedback loop) / L_repair_blind (same
budget, no feedback), which bypass the structural gate.

Run from the repository root:
    python -m scripts.ablation --layer L0
    python -m scripts.ablation --layer L_cs_rule
    python -m scripts.ablation --layer L_cs_llm --cves CVE-2018-3733
    python -m scripts.ablation --layer L0 --repeat 2          # determinism check
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import defaultdict
from pathlib import Path

# Reuse the single source of package facts + helpers.
from scripts.run_batch_dispatch import CONFIG, load_patch_context, _reflect_caller
from scripts.config.callshape_oracle import scaffold_for_case, oracle_introspection

from deltapov.observability.budget_guard import BudgetGuard, BudgetExceeded
from deltapov.observability.recorder import RunRecorder
from deltapov.orchestrator import run_one
from deltapov.synthesis.llm_reflect import make_llm_adjuster
from deltapov.synthesis.dotpath_reflect import (
    introspect_exports, llm_propose_dotpath)
from deltapov.synthesis.pbt_reflect import (
    reflect_adjustments, run_pbt_reflect, run_reflect_routed)
from deltapov.synthesis.strategies import DEFAULT_REGISTRY
from deltapov.validator.docker_runner import DockerRunner
from deltapov.dte.taint_signature import TaintSignature
from scripts._paths import ROOT
from scripts._paths import rel

PILOT = ROOT / "results/corpus"
ABL = ROOT / "results/ablation"

# Threat: advisory-information leakage. When LABEL_FREE, the per-class generator is
# routed by a class inferred from patch CODE alone (infer_class), NOT the advisory
# CWE. Cases the patch-code classifier cannot place become CWE-Unknown -> ineligible.
LABEL_FREE = False

# Robustness check over model x prompt (2x2). The LLM arms read
# DELTAPOV_PROMPT_MODE to pick a neutral vs an exploit-leading prompt (same
# oracle/seed; only the prompt text differs). MODEL_TAG is a free-form label the
# caller sets to match the configured model (e.g. "gemini", "gptoss") so the four
# cells never share an output json OR a cached proposal. Both suffix every LLM
# cache + the output json; empty MODEL_TAG + neutral reproduces the paper's names
# byte-for-byte (backward compatible).
PROMPT_MODE = "neutral"
MODEL_TAG = ""

# Localization oracle for the command-injection repair arms.
# When on, both repair arms run the package's ground-truth SecBench call-shape
# (extract_cmd_callshape -> verbatim PoC body, canary->payload) so both reach the
# shell sink, instead of the generic sole-function-export heuristic. A CEILING
# ("if reaching the sink were free"), never a method success. Standalone driver with
# k-repeat + Wilson CI: scripts/baselines/loc_oracle_cmdinj.py.
LOC_ORACLE = False

STRUCTURAL_CWE = {"CWE-1321", "1321", "CWE-22", "22"}
CMDINJ_CWE = {"CWE-77", "77", "CWE-78", "78"}
BUDGET = None   # module-global BudgetGuard for repair layers; set in main()
CLASS_NAME = {
    "CWE-1321": "proto-pollution", "1321": "proto-pollution",
    "CWE-22": "path-traversal", "22": "path-traversal",
    "CWE-77": "command-injection", "77": "command-injection",
    "CWE-78": "command-injection", "78": "command-injection",
}
# entry = which code path; only ONE lever differs from L0 per layer.
LAYERS = {
    "L0":         {"entry": "reflect", "max_rounds": 1, "adjuster": "none"},
    # Delta-blind control: strip the patch Δ -> canonical gadgets / generic segments.
    # L0 vs L0_nodelta = what the guard-delta adds over a delta-blind baseline.
    "L0_nodelta": {"entry": "reflect", "max_rounds": 1, "adjuster": "none", "blind": True},
    # Reseed control: run the L0 floor across N deterministic seeds, best-of-N
    # under the authoritative oracle. 0 LLM. Isolates whether budget/sampling alone
    # (no reflect) solves more cases when the trigger alphabet is small.
    "L0_reseed":  {"entry": "reseed", "n": 5, "adjuster": "none"},
    # Localization CEILING (one toggle over L0): feed the ground-truth call-shape
    # SCAFFOLD (export chain / invocation family / arg order / path encoding) taken
    # from the package's own published trigger sample, INSTEAD of the harness's default guess.
    # Payload/alphabet, oracle, seed, image, deadline held identical to L0 (only the
    # call-shape moves). 0 LLM, deterministic. Reports how many floor-misses are
    # localization-limited (upper bound on passes if reaching the sink were free),
    # NOT a method success. Proto only for now; cmd-inj is a separate code path.
    "L_loc_oracle": {"entry": "loc_oracle", "max_rounds": 1, "adjuster": "none"},
    "L_dom_rule": {"entry": "reflect", "max_rounds": 3, "adjuster": "rule"},
    "L_dom_llm":  {"entry": "reflect", "max_rounds": 3, "adjuster": "llm"},
    "L_cs_rule":  {"entry": "callshape", "reflector": "rule"},
    "L_cs_llm":   {"entry": "callshape", "reflector": "llm"},
    # Routed REFLECT: diagnose sandbox error -> pick lever
    # (call-shape vs domain). L_route = full method, LLM-leaf off; L_route_llm =
    # LLM-leaf on. The pair isolates what the LLM adds inside the method.
    "L_route":     {"entry": "routed", "reflector": "rule"},
    "L_route_llm": {"entry": "routed", "reflector": "llm"},
    # Command-injection repair arms (bypass the structural gate). Feedback loop
    # vs blind resample with the same LLM budget.
    "L_repair":       {"entry": "cmdinj_repair", "n": 5, "mode": "feedback"},
    "L_repair_blind": {"entry": "cmdinj_repair", "n": 5, "mode": "blind"},
    # Model-written generator (deltapov/synthesis/hyp_arm.py): the model gets
    # ONLY pre-fix source + the CWE class (never the diff), hypothesises the trigger
    # condition and writes its own fast-check generator. Oracle/sandbox/seed/budget
    # held identical to L0; only the constraint SOURCE changes. k independent draws
    # per case (the model is nondeterministic); the fixed seed is the non-LLM part.
    "L_hyp_llm":      {"entry": "hyp_llm", "k": 5},
}


def is_repair_layer(layer: str) -> bool:
    return LAYERS.get(layer, {}).get("entry") == "cmdinj_repair"


def cmdinj_eligible(cwe: str, layer: str) -> bool:
    return is_repair_layer(layer) and str(cwe) in CMDINJ_CWE


def is_hyp_layer(layer: str) -> bool:
    return LAYERS.get(layer, {}).get("entry") == "hyp_llm"


def needs_llm(layer: str) -> bool:
    c = LAYERS[layer]
    return (c.get("adjuster") == "llm" or c.get("reflector") == "llm"
            or is_repair_layer(layer))


def _read_sig_json(cve_id: str) -> dict:
    """Signature dict for a case. Pilot (28) wrote a flat ``taint_signature.json``;
    the current pilot.py run (main-eval cases) writes ``NN_dte.json`` with the same
    payload nested under ``signature``. Accept both."""
    flat = PILOT / cve_id / "taint_signature.json"
    if flat.exists():
        return json.loads(flat.read_text(encoding="utf-8"))
    for f in sorted((PILOT / cve_id).glob("*_dte.json"), reverse=True):
        if "timing" in f.name:
            continue
        j = json.loads(f.read_text(encoding="utf-8"))
        sig = j.get("signature")
        if sig and "sigma" in sig:
            return sig
    raise FileNotFoundError(f"no taint_signature.json / *_dte.json for {cve_id}")


def load_sig(cve_id: str, cfg: dict, *, blind: bool = False) -> TaintSignature:
    """``blind=True`` zeroes the patch-derived Δ/¬San (delta-blind control): the
    strategy then falls back to canonical gadgets (proto) or generic segments
    (path), so L0 vs L0_nodelta isolates what the guard-delta actually adds."""
    d = _read_sig_json(cve_id)
    cwe = d["cwe"]
    if LABEL_FREE:
        from scripts.config.infer_class import infer_class_for_cve, CLASS_CWE
        inferred, _ = infer_class_for_cve(cve_id)
        cwe = CLASS_CWE.get(inferred, "CWE-Unknown")  # unplaceable -> ineligible
    return TaintSignature(
        cve_id="abl_" + cve_id, cwe=cwe, package=cfg["pkg"],
        sigma=d.get("sigma", []), pi=d.get("pi", []),
        delta=([] if blind else d.get("delta", [])),
        not_san=([] if blind else d.get("not_san", [])),
        function_hints=d.get("function_hints", []),
        patch_functions=d.get("patch_functions", []),
        diagnostics=d.get("diagnostics", {}),
    )


def reseed_seeds(base: int, n: int) -> list[int]:
    """Deterministic distinct seeds for the reseed control (L0_reseed).
    Pure function of (base, n) — replayable, no RNG state. First seed == base so
    L0_reseed's first attempt reproduces the L0 floor exactly."""
    return [base + 100003 * i for i in range(n)]


def fingerprint(v) -> str:
    return json.dumps(
        {"success": bool(v.success),
         "reason": v.extra.get("reason_code") or v.failure_class,
         "via": v.extra.get("dispatched_via") or v.extra.get("backend")},
        sort_keys=True, default=str)


def _intro(cfg: dict) -> dict:
    intro = {"version": cfg["ver"]}
    for k in ("api", "call_shape", "invocation", "start", "path_prefix",
              "dotpath_arg_order"):
        if cfg.get(k):
            intro[k] = cfg[k]
    return intro


def _image(cfg: dict) -> str:
    tag = cfg["pkg"].replace("@", "").replace("/", "-")
    return f"deltapov-sandbox:{tag}-{cfg['ver']}"


def _pm_suffix() -> str:
    """Cache/output suffix isolating each 2x2 cell (model x prompt). Empty tag +
    neutral == the paper's original filenames (backward compatible)."""
    tag = f"_{MODEL_TAG}" if MODEL_TAG else ""
    return f"{tag}{'_exploit' if PROMPT_MODE == 'exploit' else ''}"


def run_reflect_layer(cve_id, cfg, sig, strategy, layer, rec, llm):
    """Domain-reflect entry: L0 / L0_nodelta / L_dom_rule / L_dom_llm through run_pbt_reflect."""
    cl = LAYERS[layer]
    kind = cl["adjuster"]
    if kind == "rule":
        adjuster = reflect_adjustments
    elif kind == "llm":
        cache = ABL / f"{layer}_tokens_{cve_id}{_pm_suffix()}.json"   # tracked (L*.json), replayable
        adjuster = make_llm_adjuster(sig, llm, cache_path=cache)
    else:
        adjuster = lambda spec: []                       # never reached (max_rounds=1)
    return run_pbt_reflect(
        sig, strategy,
        runner=DockerRunner(image=_image(cfg), timeout_seconds=90),
        version=cfg["ver"], introspection=_intro(cfg), sandbox_package=None,
        max_rounds=cl["max_rounds"], adjuster=adjuster, drift_check=True, recorder=rec,
    )


def run_loc_oracle_layer(cve_id, cfg, sig, strategy, rec, intro):
    """L_loc_oracle: the L0 floor path (max_rounds=1, no adjuster, 0 LLM) but with
    the call-shape ``introspection`` REPLACED by the ground-truth scaffold from the
    package trigger sample. Everything else — the generator alphabet, seed, authoritative
    oracle (drift_check), image, deadline — is byte-identical to L0, so the only
    lever that moves is localization. The scaffold carries key-only call-shape
    (export / invocation / arg order / path encoding); the dangerous key + payload
    still come from the method, so a pass is a localization CEILING, not the PoC."""
    return run_pbt_reflect(
        sig, strategy,
        runner=DockerRunner(image=_image(cfg), timeout_seconds=90),
        seed=8821345, version=cfg["ver"], introspection=intro, sandbox_package=None,
        max_rounds=1, adjuster=lambda spec: [], drift_check=True, recorder=rec,
    )


def run_reseed_layer(cve_id, cfg, sig, strategy, layer, rec):
    """Reseed control: run the floor spec (max_rounds=1, no adjuster) across
    N deterministic seeds; best-of-N under the AUTHORITATIVE oracle. 0 LLM. Shows
    whether extra samples alone solve more cases."""
    best = None
    for sd in reseed_seeds(8821345, LAYERS[layer]["n"]):
        v = run_pbt_reflect(
            sig, strategy, runner=DockerRunner(image=_image(cfg), timeout_seconds=90),
            seed=sd, version=cfg["ver"], introspection=_intro(cfg), sandbox_package=None,
            max_rounds=1, adjuster=lambda spec: [], drift_check=True, recorder=rec)
        best = v
        if v.success:
            v.extra["reseed_hit"] = sd
            return v
    # All-miss: on bounded classes every seed draws the same tiny constantFrom
    # domain (numRuns >> |domain|), so all verdicts are identical -> last == first.
    return best


# Dot-path call-shape search space. A dot-path setter is invoked as one of
# a few exported sink names, with one of a few argument orders. Both are part of
# *integration glue*, not the exploit: the payload (canonical gadget) is fixed.
# The patch's parsePath blacklist protects every one of these sinks, so the whole
# list is the package's own patch-identified vulnerable surface — bounded, fixed,
# deterministic; this is call-shape discovery, not exploit search.
_DOTPATH_API_CANDIDATES = ["set", "str", "object", "unflatten", "put", "assign"]
_DOTPATH_ARG_ORDERS = [["obj", "path", "val"], ["path", "val", "obj"],
                       ["path", "obj", "val"]]


def run_dotpath_sweep(cve_id, cfg, sig, rec):
    """L_cs_rule for the dot-path family: deterministically sweep
    (sink api x arg order) and return the first shape that confirms under the
    AUTHORITATIVE oracle. Independent of cfg's hand-set api/order, so the lift
    over L0 is genuine call-shape discovery (the winning shape is recorded)."""
    strategy = DEFAULT_REGISTRY.for_cwe(str(sig.cwe))
    last = None
    for api in _DOTPATH_API_CANDIDATES:
        for order in _DOTPATH_ARG_ORDERS:
            intro = {**_intro(cfg), "api": api, "invocation": "dotpath_set",
                     "dotpath_arg_order": order}
            v = run_pbt_reflect(
                sig, strategy,
                runner=DockerRunner(image=_image(cfg), timeout_seconds=90),
                version=cfg["ver"], introspection=intro, sandbox_package=None,
                max_rounds=1, adjuster=lambda spec: [], drift_check=True, recorder=rec)
            last = v
            if v.success:
                v.extra["callshape_found"] = {"api": api, "arg_order": order}
                return v
    return last


def run_dotpath_sweep_llm(cve_id, cfg, sig, rec, llm):
    """L_cs_llm for the dot-path family: the LLM reads the export descriptor + fix
    diff and proposes (api, arg order), including a 1-level nested method the flat
    rule grid cannot reach (object-path's ``withInheritedProps.set``). Run the
    proposal; fall back to the deterministic sweep so L_cs_llm >= L_cs_rule by
    construction (the lift over rule is exactly the LLM's call-shape contribution)."""
    image = _image(cfg)
    desc = introspect_exports(image, cfg["pkg"])
    cache = ABL / f"L_cs_llm_dotpath_{cve_id}{_pm_suffix()}.json"   # tracked (L*.json), replayable
    try:
        proposal = llm_propose_dotpath(
            desc, load_patch_context(cve_id) or "", llm, cache_path=cache)
    except Exception:  # API down / rate-limited -> degrade to the rule sweep
        proposal = None
    if proposal:
        strategy = DEFAULT_REGISTRY.for_cwe(str(sig.cwe))
        intro = {**_intro(cfg), "api": proposal["api"], "invocation": "dotpath_set",
                 "dotpath_arg_order": proposal["arg_order"]}
        v = run_pbt_reflect(
            sig, strategy,
            runner=DockerRunner(image=image, timeout_seconds=90),
            version=cfg["ver"], introspection=intro, sandbox_package=None,
            max_rounds=1, adjuster=lambda spec: [], drift_check=True, recorder=rec)
        if v.success:
            v.extra["callshape_found"] = {**proposal, "via": "llm"}
            return v
    return run_dotpath_sweep(cve_id, cfg, sig, rec)


def run_callshape_layer(cve_id, cfg, sig, layer, rec, llm):
    """Call-shape-reflect entry: L_cs_* through run_one (backend=pbt, no Z3).

    Dot-path proto-pollution uses the (api x arg-order) sweep above; everything
    else (server-start path traversal) uses the run_one reflect_callshape path."""
    if cfg.get("invocation") == "dotpath_set":
        if LAYERS[layer]["reflector"] == "llm":
            return run_dotpath_sweep_llm(cve_id, cfg, sig, rec, llm)
        return run_dotpath_sweep(cve_id, cfg, sig, rec)
    reflector = LAYERS[layer]["reflector"]
    adv = {"cve_id": "abl_" + cve_id, "package": cfg["pkg"],
           "vuln_type": cfg.get("call_shape", "")}
    pctx = load_patch_context(cve_id)
    if pctx:
        adv["patch_context"] = pctx
    cs_cache = (ABL / f"{layer}_callshape_{cve_id}{_pm_suffix()}.json") if reflector == "llm" else None
    return run_one(
        PILOT / cve_id, signature=sig, advisory_override=adv,
        backend="pbt", reflect_callshape=True, reflector=reflector,
        llm=(llm if reflector == "llm" else None),
        sandbox_runner=DockerRunner(image=_image(cfg), timeout_seconds=90),
        sandbox_package=None, package_introspection=_intro(cfg), recorder=rec,
        callshape_cache_path=cs_cache,
    )


def run_routed_layer(cve_id, cfg, sig, strategy, layer, rec, llm):
    """Routed REFLECT: diagnose the sandbox error -> pick lever (call-shape vs
    domain). ``reflector`` selects the LLM-leaf arm (call-shape proposer + domain
    adjuster); ``rule`` keeps the whole run LLM-free."""
    reflector = LAYERS[layer]["reflector"]
    cs_cache = None
    if reflector == "llm":
        cache = ABL / f"{layer}_tokens_{cve_id}{_pm_suffix()}.json"   # tracked, replayable
        adjuster = make_llm_adjuster(sig, llm, cache_path=cache)
        cs_cache = ABL / f"{layer}_callshape_{cve_id}{_pm_suffix()}.json"   # tracked, replayable
    else:
        adjuster = reflect_adjustments
    return run_reflect_routed(
        sig, strategy,
        runner=DockerRunner(image=_image(cfg), timeout_seconds=90),
        version=cfg["ver"], introspection=_intro(cfg), sandbox_package=None,
        max_domain_rounds=3, adjuster=adjuster, reflector=reflector,
        llm=(llm if reflector == "llm" else None),
        drift_check=True, recorder=rec, callshape_cache_path=cs_cache,
    )


def run_cmdinj_repair_layer(cve_id, cfg, sig, strategy, layer, rec, llm):
    """Command-injection repair arms: feedback loop (run_witness_repair)
    or blind resample (run_blind_resample), on the authoritative oracle. The LLM is
    metered into the module BudgetGuard (chars/4 estimate) so a runaway loop hard-stops."""
    from deltapov.synthesis.pbt_execute import execute_spec
    from deltapov.synthesis.witness_repair import (
        run_witness_repair, run_blind_resample, parse_probe)
    runner = DockerRunner(image=_image(cfg), timeout_seconds=90)
    base = strategy.build_generator_spec(sig, introspection=_intro(cfg))

    # --loc-oracle: replace the generic sole-function-export executor/probe with the
    # ground-truth SecBench call-shape (both arms reach the sink). A censored PoC
    # (no touch-canary) falls back to the generic path so the arm still runs.
    loc_body = None
    if LOC_ORACLE:
        from scripts.config.callshape_oracle import extract_cmd_callshape
        cs = extract_cmd_callshape(cve_id, cfg["pkg"], cfg["ver"])
        loc_body = None if cs.get("censor_reason") else cs.get("poc_body")

    if loc_body:
        from deltapov.synthesis.cmd_loc_oracle import (
            make_localized_executor, make_localized_probe_runner)
        executor = make_localized_executor(runner, loc_body, cfg["ver"])
        probe_runner = make_localized_probe_runner(runner, loc_body, cfg["ver"])
    else:
        def executor(spec):
            return execute_spec(sig, strategy, spec, runner=runner, version=cfg["ver"],
                                package=None, drift_check=True)

        def probe_runner(spec, witness):
            # One EXTRA Docker exec per feedback round (on top of execute_spec) to get
            # the dynamic reachability signal. L_repair pays this; L_repair_blind has no probe.
            # The arms stay budget-"matched" on LLM calls, not on Docker time.
            res = runner.run(strategy.build_probe_pov(spec, witness or {}),
                             package=None, version=cfg["ver"])
            return parse_probe(getattr(res, "stdout", "") or "")

    def metered_llm(prompt):
        resp = llm(prompt)
        if BUDGET is not None:
            BUDGET.charge(prompt_tokens=len(prompt) // 4,
                          completion_tokens=len(resp or "") // 4)
        return resp

    gd = list(getattr(sig, "delta", []) or [])
    n = LAYERS[layer]["n"]
    cache_dir = ABL / f"{layer}_cache_{cve_id}"   # tracked; per-round/nonce, replayable
    if LAYERS[layer]["mode"] == "feedback":
        v, mem = run_witness_repair(base_spec=base, executor=executor, llm=metered_llm,
                                    guard_delta=gd, max_rounds=n,
                                    probe_runner=probe_runner, budget=BUDGET,
                                    cache_dir=cache_dir)
        v.extra["repair_memory"] = mem
    else:
        v, used = run_blind_resample(base_spec=base, executor=executor, llm=metered_llm,
                                     guard_delta=gd, n=n, budget=BUDGET,
                                     cache_dir=cache_dir)
        v.extra["blind_attempts"] = used
    return v


def run_hyp_layer(cve_id, cfg, sig, caller, k, rec_dir):
    """L_hyp_llm: k independent draws for one case. The model authors a fast-check
    generator from pre-fix source + CWE class; the harness applies the fixed L0
    oracle; a witness is re-confirmed through the authoritative oracle (stage B).
    Whole-module ``target`` (api=None) so the model must infer the call-shape.
    Fixed seed across draws — variance is the model's, not the sampler's. Writes
    per-draw detail to ``rec_dir/<cve>.json`` for per-case dissection."""
    from deltapov.synthesis.hyp_arm import prefix_source, run_hyp_once, run_hyp_path_once
    from dataclasses import asdict
    pre, method = prefix_source(cve_id)
    runner = DockerRunner(image=_image(cfg), timeout_seconds=90)
    is_path = str(sig.cwe) in {"CWE-22", "22"}
    runs = []
    for _ in range(k):
        if is_path:
            r = run_hyp_path_once(cve_id, cfg["pkg"], cfg, pre_fix_source=pre,
                                  caller=caller, runner=runner, version=cfg["ver"],
                                  seed=8821345)
        else:
            r = run_hyp_once(cve_id, cfg["pkg"], api=None, invocation=None,
                             pre_fix_source=pre, caller=caller, runner=runner,
                             version=cfg["ver"], seed=8821345)
        runs.append(r)
    n_conf = sum(1 for r in runs if r.confirmed)
    n_found = sum(1 for r in runs if r.found)
    n_gok = sum(1 for r in runs if r.generator_ok)
    n_ref = sum(r.refusals for r in runs)
    detail = {
        "cve": cve_id, "pkg": cfg["pkg"], "k": k,
        "source_method": method, "prefix_bytes": len(pre),
        "model": caller.model, "temperature": caller.temperature,
        "n_confirmed": n_conf, "n_found": n_found, "n_generator_ok": n_gok,
        "n_refusals": n_ref,
        "runs": [asdict(r) for r in runs],
    }
    if rec_dir is not None:
        rec_dir = Path(rec_dir); rec_dir.mkdir(parents=True, exist_ok=True)
        (rec_dir / f"{cve_id}.json").write_text(
            json.dumps(detail, indent=2, default=str), encoding="utf-8")
    # Per-case verdict = best-of-k, the setting most favourable to L_hyp_llm. The
    # success rate over the k draws is reported alongside.
    best_conf = n_conf > 0
    reason = f"confirmed {n_conf}/{k}" if best_conf else (
        f"found {n_found}/{k}, none replay-confirmed" if n_found
        else f"no witness ({n_gok}/{k} runnable)")
    t_mean = round(sum(r.t_s for r in runs) / max(1, len(runs)), 2)
    row = {"cve": cve_id, "pkg": cfg["pkg"], "cwe": str(sig.cwe),
           "cls": CLASS_NAME.get(str(sig.cwe), str(sig.cwe)),
           "eligible": True, "success": best_conf, "det": None, "reason": reason,
           "t_s": t_mean, "k": k, "n_confirmed": n_conf, "n_found": n_found,
           "n_generator_ok": n_gok, "n_refusals": n_ref,
           "model": caller.model, "source_method": method}
    return row


def run_case(cve_id: str, cfg: dict, layer: str, repeat: int, llm) -> dict:
    sig = load_sig(cve_id, cfg)
    cls = CLASS_NAME.get(str(sig.cwe), str(sig.cwe))
    if is_hyp_layer(layer):
        if str(sig.cwe) not in (STRUCTURAL_CWE | {"CWE-22", "22"}):
            return {"cve": cve_id, "pkg": cfg["pkg"], "cwe": str(sig.cwe), "cls": cls,
                    "eligible": False, "success": None, "det": None,
                    "reason": "L_hyp_llm implemented for CWE-1321 / CWE-22 (bounded-trigger)"}
        return run_hyp_layer(cve_id, cfg, sig, llm, LAYERS[layer]["k"], ABL / layer)
    if is_repair_layer(layer):
        if str(sig.cwe) not in CMDINJ_CWE:
            return {"cve": cve_id, "pkg": cfg["pkg"], "cwe": str(sig.cwe), "cls": cls,
                    "eligible": False, "success": None, "det": None,
                    "reason": "repair layer runs command-injection only"}
        from deltapov.synthesis.strategies.command_inject import CommandInjectionStrategy
        strategy = CommandInjectionStrategy()
    else:
        if str(sig.cwe) not in STRUCTURAL_CWE:
            return {"cve": cve_id, "pkg": cfg["pkg"], "cwe": str(sig.cwe), "cls": cls,
                    "eligible": False, "success": None, "det": None,
                    "reason": "transformational (C4 boundary, no PBT backend)"}
        strategy = DEFAULT_REGISTRY.for_cwe(str(sig.cwe))
        if strategy is None or not hasattr(strategy, "build_generator_spec"):
            return {"cve": cve_id, "pkg": cfg["pkg"], "cwe": str(sig.cwe), "cls": cls,
                    "eligible": False, "success": None, "det": None, "reason": "no PBT strategy"}

    entry = LAYERS[layer]["entry"]
    blind = LAYERS[layer].get("blind", False)

    # L_loc_oracle: extract the ground-truth call-shape scaffold from the PoC ONCE.
    # A censored case (PoC not a generic single-call setter) drops out of the sample
    # with its reason — never guessed, so the ceiling stays a conservative lower bound.
    scaffold = intro = None
    if entry == "loc_oracle":
        scaffold = scaffold_for_case(cve_id, cfg["pkg"], cfg["ver"])
        if scaffold.get("censor_reason"):
            return {"cve": cve_id, "pkg": cfg["pkg"], "cwe": str(sig.cwe), "cls": cls,
                    "eligible": True, "success": None, "det": None, "censored": True,
                    "reason": "censored: " + scaffold["censor_reason"],
                    "poc_call": scaffold.get("poc_call")}
        intro = oracle_introspection(scaffold, cfg["ver"])

    fps, last = [], None
    t0 = time.monotonic()
    for i in range(repeat):
        rec = RunRecorder(cve_id=cve_id,
                          artifacts_dir=ABL / layer / f"{cve_id}_run{i}",
                          history_path=ABL / "history.jsonl")
        if entry == "callshape":
            v = run_callshape_layer(cve_id, cfg, load_sig(cve_id, cfg, blind=blind), layer, rec, llm)
        elif entry == "routed":
            v = run_routed_layer(cve_id, cfg, load_sig(cve_id, cfg, blind=blind), strategy, layer, rec, llm)
        elif entry == "reseed":
            v = run_reseed_layer(cve_id, cfg, load_sig(cve_id, cfg, blind=blind), strategy, layer, rec)
        elif entry == "loc_oracle":
            v = run_loc_oracle_layer(cve_id, cfg, load_sig(cve_id, cfg, blind=blind), strategy, rec, intro)
        elif entry == "cmdinj_repair":
            v = run_cmdinj_repair_layer(cve_id, cfg, load_sig(cve_id, cfg, blind=blind),
                                        strategy, layer, rec, llm)
        else:
            v = run_reflect_layer(cve_id, cfg, load_sig(cve_id, cfg, blind=blind), strategy, layer, rec, llm)
        fps.append(fingerprint(v))
        last = v
    det = (len(set(fps)) == 1) if repeat > 1 else None
    # Wall clock for the whole arm on this case (build excluded, images pre-built):
    # for a confirmed case this is time-to-PoV; for a miss it is time-to-give-up.
    # Same measurement for every layer, so the three arms stay comparable.
    row = {"cve": cve_id, "pkg": cfg["pkg"], "cwe": str(last.cwe), "cls": cls,
           "eligible": True, "success": bool(last.success), "det": det,
           "reason": last.extra.get("reason_code") or last.failure_class,
           "t_s": round(time.monotonic() - t0, 2)}
    for k in ("generator_ok", "n_llm_calls", "n_retries", "refusals", "model"):
        if k in last.extra:
            row[k] = last.extra[k]
    if scaffold is not None:      # L_loc_oracle: record the fed call-shape + diagnostic
        row["censored"] = False
        row["poc_call"] = scaffold.get("poc_call")
        row["scaffold"] = {k: scaffold.get(k) for k in
                           ("api", "invocation", "arg_order", "path_style", "oracle_target")}
    return row


def main() -> None:
    global ABL, LABEL_FREE, BUDGET, PROMPT_MODE, MODEL_TAG, LOC_ORACLE
    ap = argparse.ArgumentParser()
    ap.add_argument("--layer", default="L0", choices=list(LAYERS))
    ap.add_argument("--cves", default="", help="comma list, or 'all' (default: all)")
    ap.add_argument("--repeat", type=int, default=1, help=">1 = determinism check")
    ap.add_argument("--out-root", default="", metavar="DIR",
                    help="write every artifact under DIR instead of results/; inputs "
                         "are still read from results/, so the recorded evidence is untouched")
    ap.add_argument("--eval", action="store_true",
                    help="run main-eval cases (EVAL_CONFIG) -> results/eval/ (keeps results/ablation/ = s4 pilot)")
    ap.add_argument("--set", default="", choices=["", "a1_boundary", "hyp20", "pathtrav"],
                    help="named held-out case set: 'a1_boundary' (the 21 frozen bounded cases held out "
                         "of the L0 floor) -> results/holdout_a1/ (held-out set); "
                         "'hyp20' (the frozen 20 proto cases of the constraint-source comparison, "
                         "read from results/ablation_hyp/case_set.txt) -> results/ablation_hyp/")
    ap.add_argument("--label-free", action="store_true",
                    help="route per-class generator by patch-code inference, not the advisory CWE "
                         "(advisory-leakage threat ablation); writes <layer>_labelfree.json")
    ap.add_argument("--prompt-mode", default="neutral", choices=["neutral", "exploit"],
                    help="LLM arm prompt (C1 robustness ablation): 'neutral' (default, paper) "
                         "or 'exploit' (security-aware, names the defect class); exploit suffixes "
                         "every LLM cache + the output json with _exploit")
    ap.add_argument("--model-tag", default="",
                    help="short label of the configured LLM (e.g. gemini, gptoss) so the four "
                         "2x2 cells never share a cache/output; empty = paper's original names")
    ap.add_argument("--loc-oracle", action="store_true",
                    help="command-injection repair arms only: feed the ground-truth SecBench "
                         "call-shape into BOTH arms so they reach the shell sink (localization "
                         "CEILING for C3). Standalone k-repeat driver: scripts/baselines/loc_oracle_cmdinj.py")
    args = ap.parse_args()
    OUT_ROOT = Path(args.out_root).expanduser() if args.out_root else ROOT / "results"
    ABL = OUT_ROOT / "ablation"
    LABEL_FREE = args.label_free
    LOC_ORACLE = args.loc_oracle
    PROMPT_MODE = args.prompt_mode
    MODEL_TAG = args.model_tag.strip().replace(" ", "-")
    os.environ["DELTAPOV_PROMPT_MODE"] = PROMPT_MODE   # read by the LLM-arm modules
    if is_repair_layer(args.layer):
        p_in = float(os.environ.get("REPAIR_PRICE_IN", "0") or 0)
        p_out = float(os.environ.get("REPAIR_PRICE_OUT", "0") or 0)
        BUDGET = BudgetGuard(
            limit_usd=float(os.environ.get("REPAIR_BUDGET_USD", "3") or 3),
            price_in=p_in, price_out=p_out)
        if p_in == 0 and p_out == 0:
            print("[budget] WARNING: REPAIR_PRICE_IN/OUT unset -> spend stays $0, "
                  "the USD cap is DISABLED. Set both (per-token USD) to arm the hard-stop.")

    os.environ.setdefault("DELTAPOV_BATCH_ID", f"ablation-{args.layer}")
    cfg_map = dict(CONFIG)
    if args.set == "a1_boundary":
        from scripts.config.eval_config import A1_BOUNDARY
        cfg_map.update(A1_BOUNDARY)
        ABL = OUT_ROOT / "holdout_a1"           # held-out set; keep the L0 results untouched
        default_cves = list(A1_BOUNDARY)
    elif args.set == "hyp20":
        # Constraint-source comparison. On duplicate cases EVAL_CONFIG overrides
        # CONFIG; the case list is the frozen file, never a literal
        # here, so the set cannot drift between arms.
        from scripts.config.eval_config import EVAL_CONFIG
        cfg_map.update(EVAL_CONFIG)
        ABL = OUT_ROOT / "ablation_hyp"         # keep the floor sets untouched
        default_cves = [ln.split()[0] for ln in
                        (ABL / "case_set.txt").read_text(encoding="utf-8").splitlines()
                        if ln.strip() and not ln.startswith("#")]
    elif args.set == "pathtrav":
        # Path-traversal arm of the comparison (second bounded-trigger class). Cases
        # are pilot CONFIG; frozen list in results/ablation_hyp/pathtrav_set.txt.
        # Output -> results/ablation_hyp/pathtrav/ so it never clobbers the proto set.
        ABL = OUT_ROOT / "ablation_hyp/pathtrav"
        default_cves = [ln.split()[0] for ln in
                        (ROOT / "results/ablation_hyp/pathtrav_set.txt").read_text(encoding="utf-8").splitlines()
                        if ln.strip() and not ln.startswith("#")]
    elif args.eval:
        from scripts.config.eval_config import EVAL_CONFIG
        cfg_map.update(EVAL_CONFIG)
        ABL = OUT_ROOT / "eval"                 # don't clobber the pilot ablation
        default_cves = list(EVAL_CONFIG)
    else:
        default_cves = list(CONFIG)
    cves = (default_cves if args.cves in ("", "all")
            else [c.strip() for c in args.cves.split(",") if c.strip()])
    if set(cves) < set(default_cves) and not args.out_root:
        summary = ABL / f"{args.layer}.json"
        print(f"ablation: --cves selects {len(cves)} of {len(default_cves)} cases, and the "
              f"summary is written whole, so this run would replace {rel(summary)} with a "
              f"{len(cves)}-row file. Pass --out-root <dir> to put the subset somewhere "
              f"else; the recorded summary stays as it is.", file=sys.stderr)
        raise SystemExit(2)
    if is_hyp_layer(args.layer):
        from deltapov.synthesis.hyp_arm import make_hyp_caller
        temp = float(os.environ.get("HYP_TEMPERATURE", "0.7"))
        llm = make_hyp_caller(temperature=temp)
        print(f"[hyp] L_hyp_llm: model={llm.model} temperature={llm.temperature} "
              f"k={LAYERS[args.layer]['k']} seed=8821345 (fixed)")
    else:
        llm = _reflect_caller() if needs_llm(args.layer) else None

    rows = []
    for cve_id in cves:
        try:
            rows.append(run_case(cve_id, cfg_map[cve_id], args.layer, args.repeat, llm))
        except BudgetExceeded as exc:
            # A global cap trip must ABORT the sweep, not be swallowed as one more
            # case failure (which would silently burn Docker time on every remaining
            # case and mislabel a budget stop as ordinary failures).
            print(f"[budget] cap hit on {cve_id}: {exc} -- aborting sweep")
            break
        except Exception as exc:
            rows.append({"cve": cve_id, "pkg": cfg_map.get(cve_id, {}).get("pkg", "?"), "cwe": "?",
                         "cls": "?", "eligible": True, "success": False, "det": None,
                         "reason": str(exc)[:70]})

    print("\n%-22s %-18s %-16s %-8s %-5s %-8s %s" %
          ("CVE", "package", "class", "success", "det", "t_s", "reason"))
    print("-" * 108)
    for r in sorted(rows, key=lambda x: (x["cls"], x["cve"])):
        det = "" if r["det"] is None else ("ok" if r["det"] else "DIFF")
        succ = "n/a" if r["success"] is None else str(r["success"])
        print("%-22s %-18s %-16s %-8s %-5s %-8s %s" %
              (r["cve"], r["pkg"], r["cls"], succ, det, r.get("t_s", ""), r["reason"]))

    print(f"\n## Ablation {args.layer} — per-class (repeat={args.repeat})")
    by_cls = defaultdict(list)
    for r in rows:
        by_cls[r["cls"]].append(r)
    for cls, rs in sorted(by_cls.items()):
        elig = [r for r in rs if r["eligible"]]
        if not elig:
            print(f"- {cls}: {len(rs)} cases, none PBT-eligible (C4 boundary)")
            continue
        ok = sum(1 for r in elig if r["success"])
        line = f"- {cls}: success {ok}/{len(elig)}"
        n_det = sum(1 for r in elig if r["det"] is not None)
        if n_det:
            line += f"  ·  deterministic {sum(1 for r in elig if r['det'])}/{n_det}"
        print(line)

    ABL.mkdir(parents=True, exist_ok=True)
    out = ABL / (f"{args.layer}_labelfree{_pm_suffix()}.json" if LABEL_FREE
                 else f"{args.layer}{_pm_suffix()}.json")
    out.write_text(json.dumps(rows, indent=2, default=str), encoding="utf-8")
    print(f"\n[written] {rel(out)}")

    if BUDGET is not None:
        print(f"[budget] LLM spend estimate: ${BUDGET.spent_usd:.4f} over {BUDGET.calls} calls")


if __name__ == "__main__":
    main()
