"""Aggregate the L_loc_oracle localization-ceiling ablation into comparison.json,
a tab:ladder-style LaTeX fragment, and a short reading. Self-checks the
aggregates against the per-case rows (assert-consistent, like gen_numbers.py).

Baseline = a FRESH current-config L0 (results/eval/loc_oracle/L0_fresh_29.json),
NOT the stale results/eval/L0_singlerun.json (recorded before some call shapes were corrected; the
regression that surfaced this is reported under `staleness`).

Reads (under the repository root):
  results/eval/loc_oracle/case_set_proto.txt   frozen 29 membership + STALE L0 reason
  results/eval/loc_oracle/callshape_table.json scaffold per case (from PoC)
  results/eval/loc_oracle/L0_fresh_29.json     fresh current-config L0 on the 29 (baseline)
  results/eval/L_loc_oracle.json               L_loc_oracle verdicts (repeat=2)
  results/eval/L0.json                         fresh full-44 L0 (overall floor; optional)
  results/_variants/eval/L0_singlerun.json     STALE frozen floor (staleness note)

Writes: comparison.json, tab_localization.tex, reading.md under results/eval/loc_oracle/.
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path
from scripts._paths import ROOT, rel

BASE = ROOT / "results/eval"
LOC = BASE / "loc_oracle"
# The superseded single-run floor lives under _variants/, not eval/; comparison.json
# has always recorded it there. See results/_variants/README.md.
VARIANTS = ROOT / "results" / "_variants" / "eval"


def _load(p):
    p = Path(p)
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def _require(*paths):
    """Refuse rather than report zeros when an input is absent.

    Every column below is a join over these files, and a missing one silently
    empties its side of the join: the localization row would print a 0 baseline and
    an inflated lift, contradicting the paper for a reason the output does not show.
    """
    missing = [p for p in paths if not Path(p).exists()]
    if missing:
        print("loc_oracle_report: required inputs are missing, nothing was written:",
              file=sys.stderr)
        for m in missing:
            print(f"  {rel(m)}", file=sys.stderr)
        raise SystemExit(2)


def _by_cve(rows):
    return {r["cve"]: r for r in (rows or [])}


def _conf(row):
    return bool(row.get("success")) if row else False


def main() -> None:
    frozen = []
    for ln in (LOC / "case_set_proto.txt").read_text(encoding="utf-8").splitlines():
        if ln.strip() and not ln.startswith("#"):
            cve, pkg, ver, reason = ln.split("\t")
            frozen.append({"cve": cve, "pkg": pkg, "ver": ver, "stale_l0_reason": reason})
    cves = [f["cve"] for f in frozen]

    _require(LOC / "callshape_table.json", BASE / "L_loc_oracle.json",
             LOC / "L0_fresh_29.json", VARIANTS / "L0_singlerun.json")

    scaffold = _by_cve(_load(LOC / "callshape_table.json"))
    loc = _by_cve(_load(BASE / "L_loc_oracle.json"))
    fresh29 = _by_cve(_load(LOC / "L0_fresh_29.json"))
    full44 = _by_cve(_load(BASE / "L0.json"))       # fresh full-44 (may be present)
    stale = _by_cve(_load(VARIANTS / "L0_singlerun.json"))

    # --- per-case join -------------------------------------------------------
    cases = []
    for f in frozen:
        cve = f["cve"]
        sc = scaffold.get(cve, {})
        lo = loc.get(cve, {})
        censored = bool(sc.get("censor_reason"))
        cases.append({
            "cve": cve, "pkg": f["pkg"], "stale_l0_reason": f["stale_l0_reason"],
            "censored": censored, "censor_reason": sc.get("censor_reason"),
            "poc_call": sc.get("poc_call"),
            "scaffold": None if censored else {
                "api": sc.get("api"), "invocation": sc.get("invocation"),
                "arg_order": sc.get("arg_order"), "path_style": sc.get("path_style"),
                "oracle_target": sc.get("oracle_target")},
            "l0_fresh_success": _conf(fresh29.get(cve)),
            "l0_fresh_reason": (fresh29.get(cve) or {}).get("reason"),
            "loc_success": (None if censored else _conf(lo)),
            "loc_reason": (None if censored else lo.get("reason")),
            "loc_det": (None if censored else lo.get("det")),
        })

    usable = [c for c in cases if not c["censored"]]
    censored = [c for c in cases if c["censored"]]
    loc_conf = [c for c in usable if c["loc_success"]]
    still = [c for c in usable if not c["loc_success"]]

    # current-config L0 already confirms these floor-misses (their call
    # shapes were corrected in eval_config).
    config_rescued = [c for c in cases if c["l0_fresh_success"]]
    # NET-NEW localization headroom the oracle adds over the current config.
    net_new = [c for c in loc_conf if not c["l0_fresh_success"]]
    # monotonicity: every config-rescued case must also pass under the oracle.
    non_monotone = [c["cve"] for c in config_rescued if not c["loc_success"]]

    # what the flip fixed, by the STALE floor's failure sub-type
    flip_by_stale = Counter(c["stale_l0_reason"] for c in loc_conf)
    # still-fail: report ACTUAL reason (own-property is annotation, not a predictor)
    still_detail = [{"cve": c["cve"], "pkg": c["pkg"], "loc_reason": c["loc_reason"],
                     "path_style": c["scaffold"]["path_style"],
                     "oracle_target": c["scaffold"]["oracle_target"]} for c in still]

    det_ok = sum(1 for c in usable if c["loc_det"] is True)
    det_diff = [c["cve"] for c in usable if c["loc_det"] is False]

    # --- overall floor (optional, from fresh full-44) ------------------------
    overall = None
    if full44:
        proto = [r for r in full44.values() if r.get("cls") == "proto-pollution" and r.get("eligible")]
        conf_now = sum(1 for r in proto if r.get("success"))
        overall = {"eligible": len(proto), "l0_confirmed_current": conf_now,
                   "note": "fresh full-44 eval proto floor under current config"}
    staleness = None
    if stale:
        proto_stale = [r for r in stale.values() if r.get("cls") == "proto-pollution" and r.get("eligible")]
        conf_stale = sum(1 for r in proto_stale if r.get("success"))
        staleness = {
            "stale_file": "results/eval/L0_singlerun.json",
            "stale_proto_confirmed": conf_stale, "stale_proto_eligible": len(proto_stale),
            "config_rescued_among_29": len(config_rescued),
            "config_rescued_cves": [c["cve"] for c in config_rescued],
            "explanation": "current eval_config carries 'Wave-2' call-shape fixes absent "
                           "when L0_singlerun.json was written; a fresh L0 confirms these "
                           "8 without any oracle. They are localization fixed via config."}

    comparison = {
        "class": "prototype-pollution",
        "set": "frozen 29 floor-misses of the (stale) L0_singlerun floor; baseline re-run under current config",
        "n_floor_miss": len(cases),
        "n_usable_scaffold": len(usable),
        "n_censored": len(censored),
        "baseline_current_L0": {
            "confirmed_on_29": len(config_rescued),
            "cves": [c["cve"] for c in config_rescued]},
        "loc_oracle": {
            "confirmed_on_29": len(loc_conf),
            "cves": [c["cve"] for c in loc_conf],
            "net_new_over_current_config": len(net_new),
            "net_new_cves": [(c["cve"], c["pkg"],
                              c["scaffold"]["invocation"], c["scaffold"]["api"],
                              c["scaffold"]["path_style"]) for c in net_new],
            "vs_stale_floor_all_29_missed_lift": len(loc_conf),
            "non_monotone_regressions": non_monotone,
        },
        "flip_by_stale_l0_reason": dict(flip_by_stale),
        "still_fail": {"n": len(still), "detail": still_detail},
        "determinism_repeat2": {"det_ok": det_ok, "total_usable": len(usable), "det_diff": det_diff},
        "overall_floor_current": overall,
        "staleness": staleness,
        "censored_list": [{"cve": c["cve"], "pkg": c["pkg"], "reason": c["censor_reason"],
                           "poc_call": c["poc_call"]} for c in censored],
        "cases": cases,
    }

    # --- self-consistency asserts -------------------------------------------
    errs = []
    if len(usable) + len(censored) != len(cases):
        errs.append("usable + censored != floor-miss")
    if len(loc_conf) + len(still) != len(usable):
        errs.append("loc_conf + still != usable")
    if len(config_rescued) + len(net_new) != len(loc_conf):
        errs.append("config_rescued + net_new != loc_conf")
    if non_monotone:
        errs.append(f"non-monotone: config-rescued but oracle-fail: {non_monotone}")
    comparison["self_check"] = {"ok": not errs, "errors": errs}
    (LOC / "comparison.json").write_text(json.dumps(comparison, indent=2), encoding="utf-8")

    # --- tab:ladder-style LaTeX fragment ------------------------------------
    tex = r"""%% Auto-generated by scripts/tables/loc_oracle_report.py — localization ceiling.
%% Companion to tab:ladder. On the %(fm)d prototype-pollution floor-misses, the
%% localization ORACLE feeds each case the ground-truth call-shape scaffold
%% (export / invocation / arg-order / path-encoding) from its published PoC;
%% payload, oracle, seed, image, deadline held identical to L0. It is an UPPER
%% BOUND on passes if reaching the sink were free, not a method success.
\begin{table}[t]\centering\small
\caption{Localization ceiling on the %(fm)d prototype-pollution floor-misses.
``L0'' is the current-config deterministic floor; ``usable'' drops %(cen)d cases whose
PoC is not a generic single-call setter (censored, listed); ``+loc.\ oracle'' feeds
the ground-truth call-shape. The oracle lifts %(net)d cases over the current config
(and %(loc)d over the stale floor); %(sf)d resist perfect localization.}\label{tab:localization}
\begin{tabular}{lccccc}
\toprule
Class & floor-miss & usable & L0 & +loc.\ oracle & net lift \\
\midrule
Prototype pollution & %(fm)d & %(usable)d & %(l0)d & %(loc)d & +%(net)d \\
\bottomrule
\end{tabular}
\end{table}
""" % {"fm": len(cases), "usable": len(usable), "cen": len(censored),
       "l0": len(config_rescued), "loc": len(loc_conf), "net": len(net_new),
       "sf": len(still)}
    (LOC / "tab_localization.tex").write_text(tex, encoding="utf-8")

    # --- reading -------------------------------------------------------------
    def lst(cs, key="cve"):
        return ", ".join(f"{c['cve']} ({c['pkg']})" for c in cs)

    reading = f"""# Localization ceiling (L_loc_oracle) — reading

Set: {len(cases)} prototype-pollution floor-misses (frozen before running,
`case_set_proto.txt`). One toggle over L0: feed the ground-truth call-shape
SCAFFOLD (export chain / invocation family / argument order / path encoding) from
each package's published SecBench.js PoC; payload, oracle (strict global
`Object.prototype`), seed, image, deadline held identical to L0. A pass is an
UPPER BOUND ("if reaching the sink were free"), not a method success. 0 LLM;
deterministic (repeat=2: {det_ok}/{len(usable)} byte-identical).

## Baseline correction (found by the L0 regression)
The frozen floor file `L0_singlerun.json` is STALE: it predates the "Wave-2"
call-shape corrections now committed to `eval_config.py`. A fresh current-config
L0 already confirms {len(config_rescued)} of the 29 with NO oracle
({', '.join(c['cve'] for c in config_rescued)}) — localization fixed via config.
So the honest baseline is the fresh L0 ({len(config_rescued)}/29), not the stale 0/29.

## Result
- Usable scaffold: {len(usable)}/{len(cases)} (censored {len(censored)}: PoC not a generic
  single-call setter — curried setter, get-then-assign, single-arg factory,
  file/async, inlined function, merge-needs-options, submodule import).
- Localization oracle confirms **{len(loc_conf)}/{len(usable)}** floor-misses under the strict
  standalone oracle. Over the current-config L0 that is **+{len(net_new)} net-new**
  ({len(config_rescued)} -> {len(loc_conf)}); over the stale floor it is +{len(loc_conf)}.
- Every net-new lift is a call-shape correction with the METHOD's own payload
  (wrong invocation family, wrong export, or wrong path encoding in the config):
  {', '.join(f"{c['cve']} ({c['pkg']}: {c['scaffold']['invocation']}/{c['scaffold']['api'] or 'default'}/{c['scaffold']['path_style']})" for c in net_new)}.
- Still fail with perfect (generic) localization: {len(still)}.
  {'; '.join(f"{c['cve']} ({c['pkg']}, {c['loc_reason']}, PoC-asserts={c['scaffold']['oracle_target']})" for c in still)}.
  Two sub-groups: (a) PoC asserts an OWN property, not a fresh `{{}}`
  ({', '.join(c['pkg'] for c in still if c['scaffold']['oracle_target'] == 'own') or 'none'})
  -> the published exploit only writes an own property, so the strict global
  oracle rejects it correctly = execution-grounded true negatives (the paper's
  "polluted a local object" category). (b) PoC asserts global but the exact
  scaffold yields no in-process witness here
  ({', '.join(c['pkg'] for c in still if c['scaffold']['oracle_target'] != 'own') or 'none'})
  -> jsonpointer needs a package-specific nested-array prefix the generic
  array-of-arrays encoding omits; mpath's global claim does not reproduce under
  its own PoC call-shape in the sandbox (a residual localization detail beyond the
  four generic dimensions). None is an exploit-space/payload gap.

## What the lift is made of (by the stale floor's failure sub-type)
{json.dumps(dict(flip_by_stale), indent=2)}
- `witness_oracle_mismatch` = polluted in process but the strict standalone replay
  used the wrong invocation (wrong-invocation cohort).
- `no_witness_in_domain` = never reached the sink under the harness's default
  invocation (e.g. object-path needs a nested-array path, not a dotted string).

## Reading
On these floor-misses the bottleneck is reaching the sink (localization), not the
patch constraint or the LLM: {len(loc_conf)}/{len(usable)} confirm on call-shape alone with the
method's own payload, and the only cases that resist are true negatives (no global
pollution) or a single package-specific path form. This is the execution-grounded
version of the paper's floor-miss audit (Sec. results-ladder), which inferred the
same split from reason codes.

## Command-injection (undetermined cell): NOT run this round (deferred).
cmd-inj routes through the repair arms (Z3+LLM), a separate code path, and the
"13 localization-censored" set needs its own verification. See handoff.
"""
    (LOC / "reading.md").write_text(reading, encoding="utf-8")

    # --- console summary -----------------------------------------------------
    print(f"floor-miss={len(cases)}  usable={len(usable)}  censored={len(censored)}")
    print(f"current-config L0 on 29 = {len(config_rescued)} confirmed (Wave-2 config localization): "
          f"{[c['cve'] for c in config_rescued]}")
    print(f"L_loc_oracle on 29 = {len(loc_conf)} confirmed  -> NET-NEW over current config = +{len(net_new)}: "
          f"{[c['cve'] for c in net_new]}")
    print(f"still-fail = {len(still)}: {[(c['cve'], c['loc_reason']) for c in still]}")
    print(f"flip by stale L0 reason: {dict(flip_by_stale)}")
    print(f"determinism repeat=2: {det_ok}/{len(usable)} ok  diffs={det_diff}")
    if overall:
        print(f"overall floor (fresh full-44): proto eligible={overall['eligible']} "
              f"confirmed_current={overall['l0_confirmed_current']}")
    if staleness:
        print(f"staleness: stale proto floor {staleness['stale_proto_confirmed']}/{staleness['stale_proto_eligible']}; "
              f"config rescues {staleness['config_rescued_among_29']} of the 29")
    print(f"self-check: {'OK' if comparison['self_check']['ok'] else comparison['self_check']['errors']}")
    print(f"[written] comparison.json, tab_localization.tex, reading.md")


if __name__ == "__main__":
    main()
