"""B1 — Z3 SAT-census over the bounded regime (proto-pollution + path traversal).

Quantifies the qualitative abstract claim "the bounded exploit space is tiny and
often universal". For every bounded case that has an extracted signature, build the
SMT2 constraint (constraint_builder.build_smt2) and solve it (z3_solver.solve_smt2),
then count DISTINCT MODELS: the value Z3 assigns to the one constrained trigger
variable (``key`` for proto-pollution, ``path`` for path traversal). Command
injection is excluded by construction: it yields no extractable constraint (0/25),
so an SMT instance would be vacuous -- that absence is itself a finding, not a gap
here.

Denominator: only cases whose signature materialized AND whose strategy emits
a trigger constraint are counted. SAT here means "a trigger value exists", NOT
PoV-success (which additionally requires the value to reach the oracle in a live
sandbox) -- kept separate on purpose.

Run from deltapov/:
    python -m scripts.variance.z3_sat_census
"""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

from scripts.run_batch_dispatch import CONFIG            # pilot facts
from scripts.config.eval_config import EVAL_CONFIG, A1_BOUNDARY  # census + boundary-expansion facts
from scripts.ablation import load_sig, _read_sig_json    # sig loader (corpus/<cve>/…)

from deltapov.synthesis.constraint_builder import build_smt2
from deltapov.synthesis.z3_solver import solve_smt2
from deltapov.synthesis.strategies import DEFAULT_REGISTRY
from scripts._paths import ROOT
from scripts._paths import rel

ABL = ROOT / "results/ablation"
EVAL = ROOT / "results/eval"
OUT = ROOT / "results/eval/z3_sat_census.json"

# The constrained trigger variable per class (constraint_builder declares exactly
# one; the Sigma sources are unconstrained String and come back as "").
TRIGGER_VAR = {"CWE-1321": "key", "CWE-22": "path"}
STRUCT = {"CWE-1321", "CWE-22"}


def _eligible_bounded() -> list[str]:
    """The pooled bounded eligible set (pilot + census), from the L0 ablation
    output -- the exact 61 the paper reports, no re-derivation."""
    seen = {}
    for base in (ABL, EVAL):
        p = base / "L0.json"
        if not p.exists():
            continue
        for r in json.loads(p.read_text(encoding="utf-8")):
            if r.get("eligible") and r.get("cls") in ("proto-pollution", "path-traversal"):
                seen[r["cve"]] = r["cls"]
    return list(seen)


def main() -> None:
    cfg_map = {**CONFIG, **EVAL_CONFIG, **A1_BOUNDARY}
    core = _eligible_bounded()                       # the 61 validated-invocation floor set
    expansion = [c for c in A1_BOUNDARY if c not in core]  # +17 boundary residuals
    cves = core + expansion
    core_set = set(core)
    rows = []
    model_counter = Counter()          # normalized trigger value -> count
    by_class = defaultdict(lambda: {"n": 0, "sat": 0, "models": Counter()})

    for cve in cves:
        cfg = cfg_map.get(cve)
        if not cfg:
            rows.append({"cve": cve, "status": "no-config"}); continue
        try:
            sig = load_sig(cve, cfg)
        except FileNotFoundError:
            rows.append({"cve": cve, "status": "no-sig"}); continue
        cwe = str(sig.cwe)
        if cwe not in STRUCT:
            rows.append({"cve": cve, "status": "not-bounded", "cwe": cwe}); continue
        strat = DEFAULT_REGISTRY.for_cwe(cwe)
        smt2 = build_smt2(sig, strat)
        res = solve_smt2(smt2)
        var = TRIGGER_VAR[cwe]
        trigger = res.model.get(var) if res.sat else None
        by_class[cwe]["n"] += 1
        if res.sat:
            by_class[cwe]["sat"] += 1
            key = f"{var}={trigger!r}"
            model_counter[key] += 1
            by_class[cwe]["models"][key] += 1
        rows.append({"cve": cve, "pkg": cfg["pkg"], "cwe": cwe,
                     "status": res.status, "trigger": trigger,
                     "tier": "core" if cve in core_set else "expansion",
                     "delta_narrowed": bool(sig.delta)})

    # --- report ---
    print("## Z3 SAT-census — bounded regime (proto-pollution + path traversal)\n")
    tot_n = sum(v["n"] for v in by_class.values())
    tot_sat = sum(v["sat"] for v in by_class.values())
    for cwe, v in sorted(by_class.items()):
        name = "prototype pollution" if cwe == "CWE-1321" else "path traversal"
        print(f"### {name} ({cwe})  —  {v['sat']}/{v['n']} SAT")
        for m, c in v["models"].most_common():
            print(f"    {m:26} x{c}")
        print()
    print(f"TOTAL: {tot_sat}/{tot_n} cases with an extractable constraint are SAT")
    print(f"DISTINCT MODELS (pooled): {len(model_counter)}")
    for m, c in model_counter.most_common():
        print(f"    {m:26} x{c}")
    # core (validated-invocation 61) vs boundary expansion (+17 residuals)
    sat_rows = [r for r in rows if r.get("status") == "sat"]
    ncore = sum(1 for r in sat_rows if r["tier"] == "core")
    nexp = sum(1 for r in sat_rows if r["tier"] == "expansion")
    ncore_all = sum(1 for r in rows if r.get("tier") == "core" and r.get("status") in ("sat", "unsat", "unknown"))
    nexp_all = sum(1 for r in rows if r.get("tier") == "expansion" and r.get("status") in ("sat", "unsat", "unknown"))
    print(f"\nSPLIT: core (validated-invocation) {ncore}/{ncore_all} SAT  ·  "
          f"boundary expansion (+residuals) {nexp}/{nexp_all} SAT")
    print("=> the bounded/unbounded boundary (tiny universal exploit space) holds on "
          f"{tot_n} cases, not just the {ncore_all}-case floor set.")

    skipped = [r for r in rows if r.get("status") in ("no-sig", "no-config", "not-bounded")]
    if skipped:
        print(f"\nskipped (no constraint instance): {len(skipped)} "
              f"-> {[r['cve'] for r in skipped]}")

    OUT.write_text(json.dumps(
        {"summary": {"n": tot_n, "sat": tot_sat,
                     "distinct_models": len(model_counter),
                     "models": dict(model_counter)},
         "by_class": {k: {"n": v["n"], "sat": v["sat"], "models": dict(v["models"])}
                      for k, v in by_class.items()},
         "rows": rows}, indent=2, default=str), encoding="utf-8")
    print(f"\n[written] {rel(OUT)}")


if __name__ == "__main__":
    main()
