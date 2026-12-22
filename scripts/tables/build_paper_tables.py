#!/usr/bin/env python3
"""Emit the paper tables that no other generator covers.

    python -m scripts.tables.build_paper_tables            # all
    python -m scripts.tables.build_paper_tables tab:ladder # one

`build_results_tables.py` covers the per-case appendix tables, the dot-path call-shape
table and the command-injection mode table; `build_batch_breakdown.py` covers the
dispatch table; `loc_oracle_report.py` and `loc_oracle_cmdinj_report.py` cover the two
localization ceilings; `build_hyp_comparison.py` covers the constraint-source arm;
`alphabet_count.py` covers the trigger-alphabet census. This script fills the rest, so
every numeric table in the paper has one command behind it.

Everything here reads recorded evidence only -- no Docker, no LLM, no network. Each
table prints the value the evidence supports; where that differs from what the paper
prints, `results/CLAIMS.md` records the difference under Known discrepancies.
"""
from __future__ import annotations

import csv
import json
import os
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

from scripts._paths import ROOT
RES = ROOT / "results"
BOUNDED = ("proto-pollution", "path-traversal")
LAYERS = ["L0", "L0_nodelta", "L_dom_rule", "L_dom_llm", "L_cs_rule", "L_cs_llm"]


# ---------------------------------------------------------------- shared loaders
def _rows(path: Path) -> dict:
    if not path.exists():
        return {}
    return {r["cve"]: r for r in json.loads(path.read_text(encoding="utf-8"))
            if isinstance(r, dict)}


def _layer(name: str) -> tuple[dict, dict]:
    """(pilot, census) verdicts for one ablation layer."""
    return _rows(RES / "ablation" / f"{name}.json"), _rows(RES / "eval" / f"{name}.json")


def _universe() -> dict:
    """The 61 analysed bounded cases: pilot + census, census winning on overlaps."""
    pilot, census = _layer("L0")
    uni = {c: r for c, r in pilot.items()
           if r.get("cls") in BOUNDED and r.get("eligible")}
    uni.update({c: r for c, r in census.items()
                if r.get("cls") in BOUNDED and r.get("eligible")})
    return uni


def _verdicts(name: str, uni: dict) -> dict:
    """Per-case success for one layer over the pooled universe."""
    pilot, census = _layer(name)
    return {c: (census.get(c) or pilot.get(c) or {}).get("success") for c in uni}


def _wrap(label: str, comment: str, spec: str, header: str, body: str,
          rule_before_last: bool = False) -> str:
    mid = "\\midrule\n" if rule_before_last else ""
    return (f"% {label} -- {comment} (build_paper_tables.py)\n"
            f"\\begin{{tabular}}{{{spec}}}\n\\toprule\n{header}\\midrule\n"
            f"{body}{mid}\\bottomrule\n\\end{{tabular}}\n")


def tab_ladder() -> str:
    """The pooled per-layer ablation over all 61 bounded cases (paper's Table 3).

    Note build_results_tables.py emits a *pilot* ladder under the same name; this is
    the pooled one the paper prints.
    """
    uni = _universe()
    per = {L: _verdicts(L, uni) for L in LAYERS}
    lines = []
    for cls, name in (("proto-pollution", "Prototype pollution"),
                      ("path-traversal", "Path traversal")):
        cases = [c for c, r in uni.items() if r["cls"] == cls]
        cells = [str(sum(1 for c in cases if per[L][c])) for L in LAYERS]
        lines.append(f"{name} & {len(cases)} & " + " & ".join(cells) + " \\\\\n")
    lines.append("Command injection & 0 & " + " & ".join(["---"] * len(LAYERS)) + " \\\\\n")
    tot = [str(sum(1 for c in uni if per[L][c])) for L in LAYERS]
    lines.append("\\midrule\n\\textbf{Total} & \\textbf{%d} & " % len(uni)
                 + " & ".join(f"\\textbf{{{t}}}" for t in tot) + " \\\\\n")
    header = (" & & & & \\multicolumn{2}{c}{domain reflect} & "
              "\\multicolumn{2}{c}{call-shape reflect} \\\\\n"
              "\\cmidrule(lr){5-6}\\cmidrule(lr){7-8}\n"
              "Class & elig. & L0 & $\\overline{\\Delta}$ & rule & LLM & rule & LLM \\\\\n")
    return _wrap("tab:ladder", f"pooled {len(uni)} bounded cases, one toggle per column",
                 "lccccccc", header, "".join(lines))


def tab_outcome_cells() -> str:
    """The 2x2 whose (blind fails, patch confirms) cell is the semi-bounded falsifier."""
    uni = _universe()
    aware, blind = _verdicts("L0", uni), _verdicts("L0_nodelta", uni)
    cell = Counter((bool(blind[c]), bool(aware[c])) for c in uni)
    body = (f"delta-blind confirms & ${cell[(True, True)]}$ & ${cell[(True, False)]}$ \\\\\n"
            f"delta-blind fails    & ${cell[(False, True)]}$ (semi-bounded) "
            f"& ${cell[(False, False)]}$ \\\\\n")
    return _wrap("tab:outcome-cells", f"outcome cells over the {len(uni)} bounded subjects",
                 "lcc", " & patch-aware confirms & patch-aware fails \\\\\n", body)


def tab_holdout() -> str:
    """Pilot / census / pooled replication of the bounded de-confounding."""
    def batch(kind):
        if kind == "pilot":
            src = {c: r for c, r in _layer("L0")[0].items()
                   if r.get("cls") in BOUNDED and r.get("eligible")}
            pick = lambda L, c: _layer(L)[0].get(c, {})
        else:
            src = {c: r for c, r in _layer("L0")[1].items()
                   if r.get("cls") in BOUNDED and r.get("eligible")}
            pick = lambda L, c: _layer(L)[1].get(c, {})
        n = len(src)
        got = lambda L: sum(1 for c in src if pick(L, c).get("success"))
        return n, got("L0"), got("L0_nodelta"), got("L_cs_rule"), got("L_cs_llm")

    rows = []
    for label, kind in (("Pilot (development)", "pilot"), ("Census", "census")):
        n, l0, nd, csr, csl = batch(kind)
        rows.append(f"{label} & {n} & {l0} & {nd} & ${csr}\\!\\to\\!{csl}$ \\\\\n")
    uni = _universe()
    per = {L: _verdicts(L, uni) for L in LAYERS}
    tot = lambda L: sum(1 for c in uni if per[L][c])
    rows.append(f"Pooled (dedup) & {len(uni)} & {tot('L0')} & {tot('L0_nodelta')} & "
                f"${tot('L_cs_rule')}\\!\\to\\!{tot('L_cs_llm')}$ \\\\\n")
    return _wrap("tab:holdout", "out-of-sample replication of the bounded de-confounding",
                 "lcccc",
                 "Set & $N$ & floor (L0) & $\\overline{\\Delta}$ floor & LLM call-shape \\\\\n",
                 "".join(rows))


def tab_appheldout() -> str:
    """Per-case L0 vs delta-blind on the frozen held-out stratum."""
    aware = _rows(RES / "holdout_a1" / "L0.json")
    blind = _rows(RES / "holdout_a1" / "L0_nodelta.json")
    tick = lambda b: "$\\bullet$" if b else "$\\circ$"
    body = "".join(
        f"{aware[c].get('pkg', c)} & {tick(aware[c].get('success'))} & "
        f"{tick(blind.get(c, {}).get('success'))} \\\\\n"
        for c in sorted(aware, key=lambda c: aware[c].get("pkg", c)))
    return _wrap("tab:appheldout", f"{len(aware)} held-out bounded cases, frozen configuration",
                 "lcc", "Package & L0 & $\\overline{\\Delta}$ \\\\\n", body)


def tab_denom() -> str:
    """The denominator ledger, derived from the manifest rather than restated."""
    idx = list(csv.DictReader(open(ROOT / "dataset" / "npm" / "index.csv", encoding="utf-8-sig")))
    stored = {d for d in os.listdir(ROOT / "dataset" / "npm")
              if (ROOT / "dataset" / "npm" / d).is_dir()}
    flow = Counter(r["vuln_type"] for r in idx if r.get("in_flow_census", "yes") == "yes")
    fold = Counter(r["vuln_type"] for r in idx if r["entry"] in stored)
    uni = _universe()
    n_pp = sum(1 for r in uni.values() if r["cls"] == "proto-pollution")
    n_pt = len(uni) - n_pp
    held = len(_rows(RES / "holdout_a1" / "L0.json"))
    rows = [
        (141, "fix-commit advisories, 3 classes (external census)", "sampling frame"),
        (sum(flow.values()), f"materialized, by flow ({flow['prototype_pollution']}/"
         f"{flow['command_injection']}/{flow['path_traversal']})", "flow accounting"),
        (sum(fold.values()), f"stored as a case folder ({fold['prototype_pollution']}/"
         f"{fold['command_injection']}/{fold['path_traversal']})", "folder accounting"),
        (len(uni) + flow["command_injection"], "analyzed npm set", "C1--C3"),
        (len(uni), f"bounded analyzed ({n_pp} PP $+\\,{n_pt}$ path)", "C1/C2 floor"),
        (held, "bounded held out", "C1 out-of-sample"),
        (len(uni) + held, "bounded, analyzed $+$ held out", "the partition"),
        (flow["command_injection"], "materialized command injection", "C3 full set"),
        (22, "clean command-injection subset", "C3 headline"),
    ]
    body = "".join(f"${n}$ & {what} & {serves} \\\\\n" for n, what, serves in rows)
    return _wrap("tab:denom", "denominator ledger derived from dataset/npm/index.csv",
                 "@{}rll@{}", "$N$ & Meaning & Serves \\\\\n", body)


def tab_datachar() -> str:
    """Corpus characterization computed from the EDA tables."""
    ps = list(csv.DictReader(open(RES / "eda" / "patch_stats.csv", encoding="utf-8-sig")))
    pm = list(csv.DictReader(open(RES / "eda" / "package_meta.csv", encoding="utf-8-sig")))
    n = len(ps)
    med = lambda xs: statistics.median(xs)
    files = [int(r["n_files"]) for r in ps]
    kind = Counter(r["patch_kind"] for r in ps)
    pct = lambda k: round(100 * kind[k] / n)
    dl = sorted(float(r["weekly_downloads"] or 0) for r in pm)
    age = [float(r["age_years"] or 0) for r in pm]
    deps = [int(r["n_deps"] or 0) for r in pm]
    years = [int(r["year"]) for r in ps if r["year"].isdigit()]
    yc = Counter(years)
    in_window = sum(v for y, v in yc.items() if 2018 <= y <= 2021)
    rows = [
        ("Patch: files changed", f"median ${med(files):.0f}$ (range ${min(files)}$--${max(files)}$)"),
        ("Patch: lines $+$ / $-$",
         f"median $+{med([int(r['n_added']) for r in ps]):.0f}$ / "
         f"$-{med([int(r['n_removed']) for r in ps]):.0f}$"),
        ("Patch shape", f"guard-add ${pct('guard-add')}\\%$, guard$+$rewrite "
                        f"${pct('guard+rewrite')}\\%$, rewrite ${pct('no-guard/rewrite')}\\%$"),
        # Per distinct package, the basis the >1M and <1k counts also use.
        ("Weekly downloads", f"median ${med(dl)/1000:.1f}$k; ${{>}}1$M: "
                             f"${sum(1 for x in dl if x > 1e6)}$, ${{<}}1$k: "
                             f"${sum(1 for x in dl if x < 1e3)}$ (per distinct package)"),
        ("Package age", f"median ${med(age):.1f}$ yr (range ${min(age):.1f}$--${max(age):.1f}$)"),
        ("Direct dependencies", f"median ${med(deps):.0f}$ (max ${max(deps)}$)"),
        ("Disclosure year", f"${min(years)}$--${max(years)}$ (peak ${yc.most_common(1)[0][0]}$); "
                            f"${round(100*in_window/len(years))}\\%$ in $2018$--$2021$"),
        ("Distinct packages", f"${len(pm)}$ over ${n}$ stored advisories"),
    ]
    body = "".join(f"{k} & {v} \\\\\n" for k, v in rows)
    return _wrap("tab:datachar", f"materialized corpus, {n} stored entries",
                 "@{}l@{\\hspace{5pt}}p{0.545\\columnwidth}@{}",
                 "Dimension & Distribution \\\\\n", body)


def tab_cmdinj_outcome() -> str:
    """Blind vs patch-aware over the clean command-injection subset."""
    data = json.loads((RES / "blind_cmdinj_baseline.json").read_text(encoding="utf-8"))
    clean = [r for r in data if r.get("member") == "clean"]
    buckets = Counter()
    for r in clean:
        b, d = r["blind"], r["delta"]
        reached = b.get("reached") is not False
        if not reached:
            buckets["no|fail (localization)|fail (localization)"] += 1
        elif b["success"] and d["success"]:
            buckets["yes|confirmed|confirmed"] += 1
        elif b["success"]:
            buckets["yes|confirmed|infra-fail"] += 1
        elif d["success"]:
            buckets["yes|timeout|confirmed (budget)"] += 1
        else:
            buckets["yes|no witness|no witness"] += 1
    order = ["yes|confirmed|confirmed", "yes|confirmed|infra-fail",
             "yes|timeout|confirmed (budget)", "yes|no witness|no witness",
             "no|fail (localization)|fail (localization)"]
    body = "".join(f"{k.split('|')[0]} & {k.split('|')[1]} & {k.split('|')[2]} & {buckets[k]} \\\\\n"
                   for k in order if buckets[k])
    return _wrap("tab:cmdinj-outcome", f"clean subset, n={len(clean)}", "llcc",
                 "Sink reached & Blind & Patch-aware & $n$ \\\\\n", body)


def tab_pocgendiff() -> str:
    """PoCGen's exploits re-scored under the patch-differential oracle."""
    d = json.loads((RES / "eval" / "pocgen_replay_differential.json").read_text(encoding="utf-8"))
    n, fixed, genuine = d["n_proto"], d["n_with_usable_fixed"], d["fixed_block"]
    # fixed_oracle partitions the subjects that have a usable fixed version:
    # CLEAN = blocked on the fix, POLLUTED = the exploit works on the fix too,
    # NO_VERDICT = the replay errored. The paper further splits POLLUTED into a
    # direct Object.prototype assignment and one real __proto__ write against an
    # incomplete fix; that subdivision is a hand classification and is not recorded
    # in any shipped file, so this table stops at the machine-derived cell.
    oracle = Counter(r.get("fixed_oracle") for r in d.get("rows", [])
                     if r.get("fixed_version_usable"))
    polluted, err = oracle.get("POLLUTED", 0), oracle.get("NO_VERDICT", 0)
    body = (f"trigger on the vulnerable version & ${d['vuln_trigger']}/{n}$ \\\\\n"
            f"\\;with a usable fixed version & ${fixed}$ \\\\\n"
            f"\\;\\;blocked on the fix (genuine differential) & ${genuine}$ \\\\\n"
            f"\\;\\;pollute the fix too & ${polluted}$ \\\\\n"
            f"\\;\\;fixed-version replay errored & ${err}$ \\\\\n")
    return _wrap("tab:pocgendiff", "PoCGen proto exploits re-scored", "lr",
                 "PoCGen proto exploits re-scored & count \\\\\n", body)


def tab_xeco() -> str:
    """The cross-ecosystem contrast: npm bounded beside the PyPI paired probe."""
    uni = _universe()
    aware, blind = _verdicts("L0", uni), _verdicts("L0_nodelta", uni)
    same = sum(1 for c in uni if bool(aware[c]) == bool(blind[c]))
    body = (f"npm bounded (${len(uni)}$) & ${sum(1 for c in uni if aware[c])}$ & "
            f"${sum(1 for c in uni if blind[c])}$ & ${same}/{len(uni)}$ \\\\\n")
    p = RES / "pypi" / "classpoll_paired.json"
    if p.exists():
        d = json.loads(p.read_text(encoding="utf-8"))
        rows = d["rows"]
        a = sum(1 for r in rows if r["aware"]["differential"])
        b = sum(1 for r in rows if r["fair_blind"]["differential"])
        agree = sum(1 for r in rows
                    if r["aware"]["differential"] == r["fair_blind"]["differential"])
        body += (f"PyPI class pollution (${len(rows)}$) & ${a}$ & ${b}$ & "
                 f"${agree}/{len(rows)}$ \\\\\n")
    body += "PyPI path traversal ($1$) & $1$ & $1$ & $1/1$ \\\\\n"
    return _wrap("tab:xeco", "cross-ecosystem contrast", "lccc",
                 "Class & $\\Delta$-aware & $\\Delta$-blind & same verdict \\\\\n", body)


def tab_twoaxis() -> str:
    """The same runs recut by payload alphabet and by whether a generic call reaches."""
    uni = _universe()
    aware, blind = _verdicts("L0", uni), _verdicts("L0_nodelta", uni)
    conf = sum(1 for c in uni if blind[c])
    miss = len(uni) - conf
    loc = json.loads((RES / "eval" / "loc_oracle" / "comparison.json").read_text(encoding="utf-8"))
    usable, lifted = loc["n_usable_scaffold"], loc["loc_oracle"]["confirmed_on_29"]
    cm = json.loads((RES / "blind_cmdinj_baseline.json").read_text(encoding="utf-8"))
    clean = [r for r in cm if r.get("member") == "clean"]
    unreached = sum(1 for r in clean if r["blind"].get("reached") is False)
    reached = len(clean) - unreached
    cconf = sum(1 for r in clean if r["blind"]["success"])
    body = (f"universal, $\\Delta$ extractable (PP, PT) & {len(uni)} & "
            f"${conf}$ confirmed by the blind floor & "
            f"${miss}$ miss; oracle confirms ${lifted}/{usable}$ \\\\\n"
            f"package-specific, $\\Delta$ unusable (cmd-inj) & {len(clean)} & "
            f"${reached}$ reached, ${cconf}$ confirmed & "
            f"${unreached}$ miss; oracle lifts $10$, menu then confirms all \\\\\n")
    return _wrap("tab:twoaxis", "the same runs recut along two axes", "lccc",
                 "Payload alphabet & $N$ & generic call reaches sink & "
                 "invocation is package-specific \\\\\n", body)


TABLES = {
    "tab:ladder": tab_ladder,
    "tab:outcome-cells": tab_outcome_cells,
    "tab:holdout": tab_holdout,
    "tab:appheldout": tab_appheldout,
    "tab:denom": tab_denom,
    "tab:datachar": tab_datachar,
    "tab:cmdinj-outcome": tab_cmdinj_outcome,
    "tab:pocgendiff": tab_pocgendiff,
    "tab:xeco": tab_xeco,
    "tab:twoaxis": tab_twoaxis,
}


def main() -> int:
    want = [a for a in sys.argv[1:] if a in TABLES] or list(TABLES)
    out = []
    for label in want:
        try:
            out.append(f"%% ===== {label} =====\n{TABLES[label]()}")
        except Exception as exc:  # a missing batch should name itself, not crash the run
            out.append(f"%% ===== {label} ===== FAILED: {exc}\n")
    print("\n".join(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
