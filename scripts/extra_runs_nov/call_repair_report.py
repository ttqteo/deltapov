"""Assemble and summarise the corrected deterministic call repair
L_cs_rule_keep, and diff it against the pooled L0 floor so every per-case change is
explained (both arms are deterministic, so any difference must be accountable).

Pooling rule (CLAIMS.md): the analysed bounded universe is the union of the eligible
proto-pollution + path-traversal rows of the pilot (ablation/) and the census (eval/),
de-duplicated on cve by taking the census verdict. Union = 61. Held-out = 21 (A1_BOUNDARY).

Sandbox-image note (disclosed): the 2026-11-19 prune removed the frozen images of 10 pilot
cases and 2 non-dot-path census cases that this run therefore could not execute. All 12 are
NON-dot-path, where L_cs_rule_keep delegates to the reflect branch that already keeps the
default -> keep == L0 by construction, so their verdict is CARRIED from the recorded L0
floor (never reconstructed keep-logic). The one dot-path case whose image was pruned
(pathval, CVE-2020-7751) was rebuilt and re-run for real (results/extra_runs_nov/
dev_pathval/). Held-out images were rebuilt, so the 21 run for real.

Reads:
    results/extra_runs_nov/dev_pilot/L_cs_rule_keep.json    (pilot, CONFIG)
    results/extra_runs_nov/dev_census/L_cs_rule_keep.json   (census, --eval)
    results/extra_runs_nov/dev_pathval/L_cs_rule_keep.json  (pathval rerun, optional)
    results/extra_runs_nov/holdout/L_cs_rule_keep.json      (held-out, --set a1_boundary)

Writes {summary, rows}:
    results/extra_runs_nov/dev/L_cs_rule_keep.json      (pooled 61)
    results/extra_runs_nov/holdout/L_cs_rule_keep.json  (21, rewritten)

Run from the repository root:  python -m scripts.extra_runs_nov.call_repair_report
"""
from __future__ import annotations

import json
from pathlib import Path

from scripts.run_batch_dispatch import CONFIG
from scripts.config.eval_config import EVAL_CONFIG, A1_BOUNDARY

R = Path("results")
REB = R / "extra_runs_nov"
BOUND = {"proto-pollution", "path-traversal"}
CLS = {"CWE-1321": "proto-pollution", "1321": "proto-pollution",
       "CWE-22": "path-traversal", "22": "path-traversal"}
# the 7 dot-path cases the shipped L_cs_rule BROKE (witness_oracle_mismatch); the keep
# correction must KEEP the default on them.
DEFAULT_BREAKS = ["CVE-2019-10795", "CVE-2020-28267", "CVE-2020-7638", "CVE-2020-7722",
                  "CVE-2020-7751", "CVE-2020-7772", "CVE-2021-25952"]


def load(p):
    p = Path(p)
    if not p.exists():
        return []
    d = json.loads(p.read_text(encoding="utf-8"))
    return d["rows"] if isinstance(d, dict) and "rows" in d else d


def is_errored(r) -> bool:
    """A case that did not actually run under the keep controller (pruned image)."""
    if r is None:
        return True
    if r.get("cls") not in BOUND or r.get("success") is None:
        return True
    reason = r.get("reason")
    return isinstance(reason, str) and "404" in reason


def pool_l0(pilot, census):
    """The authoritative 61-case universe + L0 verdicts (union, census wins on dedup)."""
    pb = [r for r in pilot if r.get("eligible") and r.get("cls") in BOUND]
    cb = [r for r in census if r.get("eligible") and r.get("cls") in BOUND]
    ccve = {r["cve"] for r in cb}
    m = {r["cve"]: r for r in pb if r["cve"] not in ccve}
    for r in cb:
        m[r["cve"]] = r
    return m


def assemble(universe_l0, keep_index, cfg_all):
    """One row per universe cve: real keep row where it ran, else carry L0 (non-dot-path)."""
    rows, carried = [], []
    for cve, l0 in universe_l0.items():
        kr = keep_index.get(cve)
        if not is_errored(kr):
            rows.append(kr)
            continue
        cfg = cfg_all.get(cve, {})
        dotpath = cfg.get("invocation") == "dotpath_set"
        # every carried case MUST be non-dot-path (keep == L0 there); a dot-path carry
        # would hide the correction -> flag loudly rather than silently carry.
        carry = {"cve": cve, "pkg": l0.get("pkg"), "cls": l0.get("cls"),
                 "eligible": True, "success": bool(l0.get("success")),
                 "callshape_found": "carried_L0", "callshape_docker_runs": 0, "t_s": 0,
                 "reason": "carried from recorded L0 (image pruned; non-dot-path, keep==L0)",
                 "carried": True, "carry_dotpath_WARN": dotpath}
        rows.append(carry)
        carried.append((cve, l0.get("pkg"), l0.get("cls"), bool(l0.get("success")), dotpath))
    return rows, carried


def summary(rows):
    conf = [r for r in rows if r.get("success")]
    pp = [r for r in rows if r["cls"] == "proto-pollution"]
    pa = [r for r in rows if r["cls"] == "path-traversal"]
    shapes = {"default": 0, "sweep": 0, "reflect": 0, "carried_L0": 0, "none": 0}
    for r in conf:
        cf = r.get("callshape_found")
        if isinstance(cf, dict):
            shapes["sweep"] += 1
        elif cf in shapes:
            shapes[cf] += 1
        else:
            shapes["none"] += 1
    real = [r for r in rows if not r.get("carried")]
    return {
        "n": len(rows), "confirmed": len(conf),
        "confirmed_proto": sum(1 for r in pp if r.get("success")), "n_proto": len(pp),
        "confirmed_path": sum(1 for r in pa if r.get("success")), "n_path": len(pa),
        "winning_shape": shapes,
        "n_real_run": len(real), "n_carried": len(rows) - len(real),
        "total_docker_runs": sum(int(r.get("callshape_docker_runs") or 0) for r in real),
        "total_time_s": round(sum(float(r.get("t_s") or 0) for r in real), 1),
    }


def diff_vs_floor(rows, floor_rows):
    floor = {r["cve"]: bool(r.get("success")) for r in floor_rows}
    floor_reason = {r["cve"]: r.get("reason") for r in floor_rows}
    gains, regressions, kept = [], [], []
    for r in rows:
        cve, ok, was = r["cve"], bool(r.get("success")), floor.get(r["cve"])
        lbl = f"{cve} ({r['pkg']}, {r['cls']})"
        if ok and not was:
            # distinguish a gain over a genuine floor MISS from one over a floor
            # harness_error (infra flake in the frozen floor, not a true negative).
            gains.append((lbl, r.get("callshape_found"), floor_reason.get(cve)))
        elif was and not ok:
            regressions.append((lbl, r.get("reason")))
        elif ok and was:
            kept.append(lbl)
    return gains, regressions, kept


def break_table(keep_index):
    out = []
    for cve in DEFAULT_BREAKS:
        r = keep_index.get(cve) or {}
        out.append({"cve": cve, "pkg": r.get("pkg"),
                    "keep_success": r.get("success"),
                    "keep_found": r.get("callshape_found"),
                    "keep_reason": r.get("reason")})
    return out


def main():
    cfg_all = {**CONFIG, **EVAL_CONFIG, **A1_BOUNDARY}

    # ---------- development ----------
    keep = {}
    for f in ["dev_pilot", "dev_census", "dev_pathval"]:   # pathval rerun overrides census
        for r in load(REB / f / "L_cs_rule_keep.json"):
            if r.get("cls") in BOUND or r.get("cve") in DEFAULT_BREAKS:
                keep[r["cve"]] = r
    univ = pool_l0(load(R / "ablation" / "L0.json"), load(R / "eval" / "L0.json"))
    dev_rows, carried = assemble(univ, keep, cfg_all)
    dev_sum = summary(dev_rows)
    g, reg, kept = diff_vs_floor(dev_rows, list(univ.values()))
    PRED = {"confirmed": 33, "proto": 29, "path": 4}
    dev_sum["prediction"] = PRED
    dev_sum["prediction_match"] = (dev_sum["confirmed"] == PRED["confirmed"]
                                   and dev_sum["confirmed_proto"] == PRED["proto"]
                                   and dev_sum["confirmed_path"] == PRED["path"])
    dev_sum["vs_floor"] = {"floor_confirmed": sum(1 for r in univ.values() if r.get("success")),
                           "gains": g, "regressions": reg, "n_kept": len(kept)}
    dev_sum["carried"] = carried
    dev_sum["default_break_recovery"] = break_table(keep)
    (REB / "dev").mkdir(parents=True, exist_ok=True)
    (REB / "dev" / "L_cs_rule_keep.json").write_text(
        json.dumps({"summary": dev_sum, "rows": dev_rows}, indent=2, default=str),
        encoding="utf-8")

    # ---------- held-out ----------
    # real 21-case keep run lives in holdout_sanity/ (holdout_a1/ stays the frozen L0 floor)
    ho_all = load(REB / "holdout_sanity" / "L_cs_rule_keep.json")
    ho = [r for r in ho_all if r.get("eligible") and r.get("cls") in BOUND]
    ho_err = [r for r in ho_all if is_errored(r) and (r.get("cve") in A1_BOUNDARY)]
    ho_sum = summary(ho)
    floor_ho = load(R / "holdout_a1" / "L0.json")
    gh, regh, kepth = diff_vs_floor(ho, floor_ho)
    ho_sum["prediction"] = {"confirmed": 0}
    ho_sum["prediction_match"] = ho_sum["confirmed"] == 0
    ho_sum["n_errored_images"] = len(ho_err)
    ho_sum["vs_floor"] = {"floor_confirmed": sum(1 for r in floor_ho if r.get("success")),
                          "gains": gh, "regressions": regh, "n_kept": len(kepth)}
    (REB / "holdout" / "L_cs_rule_keep.json").write_text(
        json.dumps({"summary": ho_sum, "rows": ho_all}, indent=2, default=str),
        encoding="utf-8")

    # ---------- print ----------
    def show(name, s):
        print(f"\n== {name} ==")
        print(f"  confirmed {s['confirmed']}/{s['n']}  "
              f"(proto {s['confirmed_proto']}/{s['n_proto']}, path {s['confirmed_path']}/{s['n_path']})")
        print(f"  prediction {s['prediction']} -> match={s['prediction_match']}")
        print(f"  real-run {s['n_real_run']}, carried-from-L0 {s['n_carried']}"
              + (f", image-errored {s['n_errored_images']}" if 'n_errored_images' in s else ""))
        print(f"  winning shape: {s['winning_shape']}")
        print(f"  budget (real-run only): {s['total_docker_runs']} Docker runs, {s['total_time_s']}s")
        vf = s["vs_floor"]
        print(f"  vs L0 ({vf['floor_confirmed']}): {len(vf['gains'])} gained, "
              f"{len(vf['regressions'])} regressed, {vf['n_kept']} kept")
        for lbl, cf, fr in vf["gains"]:
            tag = f" [L0 floor record = {fr}, not a genuine miss]" if fr and fr not in (
                "no_witness_in_domain", "witness_oracle_mismatch", "confirmed") else ""
            print(f"    + GAIN {lbl} via {cf}{tag}")
        for lbl, why in vf["regressions"]:
            print(f"    - REGRESSION {lbl} ({why})")

    show("DEV (pooled 61)", dev_sum)
    bad = [c for c in carried if c[4]]
    if bad:
        print(f"  !! WARNING: dot-path case(s) carried (should be rebuilt+run): {bad}")
    print("  carried-from-L0 (non-dot-path, keep==L0):")
    for cve, pkg, cls, ok, _ in carried:
        print(f"    ~ {cve} ({pkg}, {cls}) L0={ok}")
    print("  7 default-break recovery (keep must KEEP default where L_cs_rule broke it):")
    for b in dev_sum["default_break_recovery"]:
        print(f"    {b['cve']} ({b['pkg']}): success={b['keep_success']} found={b['keep_found']}")
    show("HELD-OUT (21)", ho_sum)
    print(f"\n[written] {REB/'dev'/'L_cs_rule_keep.json'}")
    print(f"[written] {REB/'holdout'/'L_cs_rule_keep.json'}")


if __name__ == "__main__":
    main()
