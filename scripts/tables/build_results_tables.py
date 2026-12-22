"""Generate the paper's Results/Eval tables from tool outputs.

Every table is derived from the JSON artifacts on disk, never hand-typed, so a
re-run after a dataset top-up (larger N) reproduces the tables verbatim. Emits
LaTeX table bodies to stdout; ``--write`` puts them in a .tex
include instead.

Tables:
  tab:dataset      -- materialized advisory count per CWE class
  tab:ladder       -- 28-case pilot, 6 ablation layers, per class
  tab:scale-deconf -- eval-set L0 vs L0_nodelta per class (with and without the patch)
  tab:callshape    -- eval dot-path L0 / L_cs_rule / L_cs_llm
  tab:cmdinj       -- command-injection failure modes, single-mode partition

Usage:
    python -m scripts.tables.build_results_tables
    python -m scripts.tables.build_results_tables --write <dest>.tex
"""
from __future__ import annotations

import argparse
import glob
import json
import os
from collections import Counter, defaultdict
from pathlib import Path

from scripts.tables.build_dte_table import is_security_guard  # same security-guard filter as pilot

from scripts._paths import ROOT, rel
DATASET = ROOT / "dataset" / "npm"
ABL = ROOT / "results" / "ablation"
EVAL = ROOT / "results" / "eval"
PILOT = ROOT / "results" / "corpus"

CWE_CLASS = {
    "CWE-1321": "Prototype pollution", "CWE-22": "Path traversal",
    "CWE-77": "Command injection", "CWE-78": "Command injection",
    "CWE-94": "Code injection",
}
# dot-path proto-pollution eval cases (the call-shape sub-family).
DOTPATH = ["CVE-2019-10793", "CVE-2020-28271", "CVE-2021-23807", "CVE-2020-28272",
           "CVE-2021-23438", "CVE-2021-23434", "CVE-2020-28273"]


def _eligible_succ(path: Path):
    """class -> (successes, eligible) from an ablation/eval layer JSON."""
    agg = defaultdict(lambda: [0, 0])
    for r in json.loads(path.read_text(encoding="utf-8")):
        if not r.get("eligible"):
            continue
        agg[r["cls"]][1] += 1
        agg[r["cls"]][0] += 1 if r.get("success") else 0
    return agg


def table_dataset() -> str:
    cnt = Counter()
    for d in glob.glob(str(DATASET / "*")):
        adv = os.path.join(d, "advisory.json")
        if not os.path.exists(adv):
            continue
        try:
            j = json.load(open(adv, encoding="utf-8"))
        except Exception:
            continue
        c = j.get("cwe_ids") or j.get("cwe") or []
        c = c[0] if isinstance(c, list) and c else (c if isinstance(c, str) else "?")
        cnt[CWE_CLASS.get(c, c)] += 1
    # This table is the FOLDER census: advisories stored here as a case folder. The
    # command-injection count therefore excludes the 4 provenance-quarantined subjects
    # and the pilot-only one, which have no folder; they are carried in
    # results/cmdinj_partition.tsv (member != "clean"/"cwe94") and in
    # dataset/npm/index.csv with an exclusion_reason, so the 105 folder census and the 110
    # flow census both remain reconstructible. See results/CLAIMS.md.
    part = _load_cmdinj_partition()
    if part:
        stored = _cmdinj_modes(part, CMDINJ_LIVE - {"pilot"})
        cnt["Command injection"] = sum(stored.values())
    order = ["Prototype pollution", "Command injection", "Path traversal"]
    rows = "".join(
        f"{cls} & {cnt.get(cls, 0)} \\\\\n" for cls in order)
    total = sum(cnt.get(c, 0) for c in order)
    return (
        "% tab:dataset -- materialized advisories per CWE class (build_results_tables.py)\n"
        "\\begin{tabular}{lc}\n\\toprule\n"
        "Vulnerability class & Advisories \\\\\n\\midrule\n"
        f"{rows}\\midrule\n\\textbf{{Total}} & \\textbf{{{total}}} \\\\\n"
        "\\bottomrule\n\\end{tabular}\n")


def table_ladder() -> str:
    layers = ["L0", "L0_nodelta", "L_dom_rule", "L_dom_llm", "L_cs_rule", "L_cs_llm"]
    data = {L: _eligible_succ(ABL / f"{L}.json") for L in layers}
    classes = ["proto-pollution", "path-traversal"]
    name = {"proto-pollution": "Prototype pollution", "path-traversal": "Path traversal"}

    def cell(L, cls):
        s, n = data[L].get(cls, [None, 0])
        return str(s) if n else "---"

    body = ""
    for cls in classes:
        elig = data["L0"].get(cls, [0, 0])[1]
        cells = " & ".join(cell(L, cls) for L in layers)
        body += f"{name[cls]} & {elig} & {cells} \\\\\n"
    body += "Command injection & 0 & " + " & ".join(["---"] * 6) + " \\\\\n"
    return (
        "% tab:ladder -- 28-case pilot, 6 layers, authoritative oracle (build_results_tables.py)\n"
        "\\begin{tabular}{lc cc cc cc}\n\\toprule\n"
        " & & & & \\multicolumn{2}{c}{domain reflect} & \\multicolumn{2}{c}{call-shape reflect} \\\\\n"
        "\\cmidrule(lr){5-6}\\cmidrule(lr){7-8}\n"
        "Class & elig. & L0 & $\\overline{\\Delta}$ & rule & LLM & rule & LLM \\\\\n"
        f"\\midrule\n{body}\\bottomrule\n\\end{{tabular}}\n")


def table_scale_deconf() -> str:
    L0 = _eligible_succ(EVAL / "L0.json")
    NB = _eligible_succ(EVAL / "L0_nodelta.json")
    classes = [c for c in L0 if c != "?"]
    name = {"proto-pollution": "Prototype pollution", "path-traversal": "Path traversal"}
    body = ""
    for cls in sorted(classes):
        s0, n = L0[cls]
        sb, _ = NB.get(cls, [0, 0])
        body += f"{name.get(cls, cls)} & {n} & {s0} & {sb} \\\\\n"
    return (
        "% tab:scale-deconf -- eval-set L0 vs L0_nodelta (delta-blind), C2-ablation at scale\n"
        "\\begin{tabular}{lccc}\n\\toprule\n"
        "Class & elig. & patch-aware (L0) & delta-blind ($\\overline{\\Delta}$) \\\\\n"
        f"\\midrule\n{body}\\bottomrule\n\\end{{tabular}}\n")


def table_callshape() -> str:
    def succ(layer):
        d = {r["cve"]: r.get("success") for r in
             json.loads((EVAL / f"{layer}.json").read_text(encoding="utf-8"))}
        return sum(1 for c in DOTPATH if d.get(c))
    n = len(DOTPATH)
    l0, lr, lm = succ("L0"), succ("L_cs_rule"), succ("L_cs_llm")
    return (
        "% tab:callshape -- eval dot-path proto-pollution call-shape lever (payload fixed)\n"
        "\\begin{tabular}{lc}\n\\toprule\n"
        "Call-shape lever & Confirmed \\\\\n\\midrule\n"
        f"L0 (naive obj-first \\texttt{{set}}) & {l0}/{n} \\\\\n"
        f"$+$ rule sweep (api $\\times$ arg-order) & {lr}/{n} \\\\\n"
        f"$+$ LLM proposer & {lm}/{n} \\\\\n"
        "\\bottomrule\n\\end{tabular}\n")


# ------------------------------------------------------ tab:deconf-combined
def _struct_rows(path: Path):
    """eligible structural records from an ablation/eval layer, keyed by cve."""
    return {r["cve"]: r for r in json.loads(path.read_text(encoding="utf-8"))
            if r.get("eligible") and r.get("cls") in ("proto-pollution", "path-traversal")}


def table_deconf_combined() -> str:
    """Patch-aware vs delta-blind at full scale: pool the pilot (results/ablation) and main-eval
    (results/eval) structural cases; report the deterministic-floor confirmations
    and the case-for-case agreement between patch-aware L0 and delta-blind
    L0_nodelta. The agreement is the number to read: it shows what the patch adds."""
    L0 = {**_struct_rows(ABL / "L0.json"), **_struct_rows(EVAL / "L0.json")}
    NB = {**_struct_rows(ABL / "L0_nodelta.json"), **_struct_rows(EVAL / "L0_nodelta.json")}
    name = {"proto-pollution": "Prototype pollution", "path-traversal": "Path traversal"}
    agg = {}  # cls -> [N, l0_succ, nb_succ, agree]
    for cve, r in L0.items():
        cls = r["cls"]
        a = agg.setdefault(cls, [0, 0, 0, 0])
        a[0] += 1
        a[1] += 1 if r.get("success") else 0
        a[2] += 1 if NB.get(cve, {}).get("success") else 0
        a[3] += 1 if bool(r.get("success")) == bool(NB.get(cve, {}).get("success")) else 0
    body, tot = "", [0, 0, 0, 0]
    for cls in ("proto-pollution", "path-traversal"):
        if cls not in agg:
            continue
        N, s0, sb, ag = agg[cls]
        for i, v in enumerate((N, s0, sb, ag)):
            tot[i] += v
        body += f"{name[cls]} & {N} & {s0} & {sb} & {ag}/{N} \\\\\n"
    return (
        "% tab:deconf-combined -- pilot+eval structural, floor + L0==L0_nodelta agreement\n"
        "\\begin{tabular}{lcccc}\n\\toprule\n"
        "Class & $N$ & L0 floor & $\\overline{\\Delta}$ floor & L0$=\\overline{\\Delta}$ \\\\\n"
        f"\\midrule\n{body}\\midrule\n"
        f"\\textbf{{Total}} & \\textbf{{{tot[0]}}} & {tot[1]} & {tot[2]} & "
        f"\\textbf{{{tot[3]}/{tot[0]}}} \\\\\n\\bottomrule\n\\end{{tabular}}\n")


# ----------------------------------------------------------------- tab:cmdinj
def _sink_swap(sig: dict) -> bool:
    diag = sig.get("diagnostics", {})
    pre = diag.get("pre", {}).get("sinks_in_cpg", {})
    post = diag.get("post", {}).get("sinks_in_cpg", {})
    a = sorted(k for k, v in pre.items() if v > 0)
    b = sorted(k for k, v in post.items() if v > 0)
    return bool(a) and a != b


def _sink_absent(sig: dict) -> bool:
    diag = sig.get("diagnostics", {})
    pre = diag.get("pre", {}).get("sinks_in_cpg", {})
    post = diag.get("post", {}).get("sinks_in_cpg", {})
    return not any(v > 0 for v in pre.values()) and not any(v > 0 for v in post.values())


def _load_cmdinj_sigs():
    """Each command-injection advisory once. A pilot case lives in ``disp_*`` and
    several were re-materialized as ``CVE-*`` by a later batch, so we dedup by
    PACKAGE (the advisory identity), preferring the pilot ``disp_*`` signature."""
    out = {}
    # disp_* first so the canonical pilot signature wins on a package collision.
    for d in sorted(glob.glob(str(PILOT / "disp_*"))) + sorted(glob.glob(str(PILOT / "CVE-*"))):
        cands = [f for f in glob.glob(os.path.join(d, "*_dte.json")) if "timing" not in f]
        if not cands:
            flat = os.path.join(d, "taint_signature.json")
            cands = [flat] if os.path.exists(flat) else []
        if not cands:
            continue
        j = json.load(open(sorted(cands, reverse=True)[0], encoding="utf-8"))
        sig = j.get("signature", j)
        cwe = sig.get("cwe") or j.get("cwe")
        if cwe not in ("CWE-77", "CWE-78"):
            continue
        pkg = (sig.get("package") or d).strip().lower()
        out.setdefault(pkg, sig)          # first (disp_) wins
    return list(out.values())


# Which membership tags make up each denominator the paper reports.
#   clean = 22 headline subset; live = 24 rows that survive the provenance audit;
#   full  = 28 materialized command-injection advisories.
CMDINJ_CLEAN = {"clean"}
CMDINJ_LIVE = {"clean", "cwe94", "pilot"}
CMDINJ_FULL = {"clean", "cwe94", "pilot", "quarantined"}


def _load_cmdinj_partition() -> dict:
    """Manually audited mode partition from results/cmdinj_partition.tsv.
    The cmd-inj mode requires reading each patch (sink rewrite vs added value-guard),
    a human judgment captured by the audit, so this table is audit-derived, not
    recomputed by the auto-heuristic, which a flow-parser bug made unreliable.

    Each row carries a ``member`` tag so one file serves every denominator: the clean
    22, the live 24, and the full materialized 28 (see the header of the TSV).
    Returns {} if the file is absent (caller falls back to the heuristic)."""
    f = ROOT / "results" / "cmdinj_partition.tsv"
    if not f.exists():
        return {}
    out = {}
    for ln in f.read_text(encoding="utf-8").splitlines():
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        parts = ln.split("\t")
        if len(parts) >= 3:
            # Legacy 4-column rows (no member tag) predate the provenance audit and
            # are all part of the live set.
            member = parts[3].strip() if len(parts) >= 5 else "clean"
            out[parts[0]] = {"pkg": parts[1], "mode": parts[2].strip(), "member": member}
    return out


def _cmdinj_modes(part: dict, members: set) -> Counter:
    """Mode histogram over the subset of the partition tagged with ``members``."""
    return Counter(v["mode"] for v in part.values() if v.get("member", "clean") in members)


def table_cmdinj() -> str:
    """Audit-derived partition (results/cmdinj_partition.tsv): A (no representation,
    sink swap/delete) / B (wrong form, string-predicate guard) / C (extractable, not
    guard, not sink-swap; principled-empty here)."""
    part = _load_cmdinj_partition()
    if part:
        clean = _cmdinj_modes(part, CMDINJ_CLEAN)
        full = _cmdinj_modes(part, CMDINJ_FULL)
    else:  # fallback: auto-heuristic (unreliable, see the docstring)
        clean = Counter()
        for sig in _load_cmdinj_sigs():
            sec = [ln for ln in sig.get("delta", []) if is_security_guard(ln)]
            clean["A" if _sink_swap(sig) else "B" if sec
                  else "C" if _sink_absent(sig) else "C"] += 1
        full = clean
    n_clean, n_full = sum(clean.values()), sum(full.values())
    rows = [("A", "sink swap/delete", "principled"),
            ("B", "guard, not invertible", "method gap"),
            ("C", "guard that bounds the trigger", "principled (empty here)")]
    # Only emit modes that actually occur on this corpus (C is principled but empty
    # here; its absence is stated in prose, not shown as a dead 0-row). A future
    # corpus with a Mode-C case makes the row reappear automatically.
    body = "".join(f"{m} & {desc} & {clean.get(m, 0)} & {full.get(m, 0)} & {lim} \\\\\n"
                   for m, desc, lim in rows if full.get(m, 0) > 0)
    return (
        f"% tab:cmdinj -- command-injection failure modes, clean={n_clean} full={n_full} "
        "(audit-derived, results/cmdinj_partition.tsv)\n"
        "\\begin{tabular}{clccl}\n\\toprule\n"
        "Mode & Why $\\Delta$ is unusable & clean & full & Limit type \\\\\n"
        f"     &                          & (${n_clean}$) & (${n_full}$) & \\\\\n\\midrule\n"
        f"{body}"
        "\\bottomrule\n\\end{tabular}\n")


def table_per_case() -> str:
    """Appendix A: every case listed, for auditability (counters cherry-picking).
    Structural: each case's L0 vs delta-blind verdict. Command injection: each
    case's failure mode. Tool-derived; re-run after a dataset top-up."""
    # --- structural (pilot + eval) ---
    L0 = {**_struct_rows(ABL / "L0.json"), **_struct_rows(EVAL / "L0.json")}
    NB = {**_struct_rows(ABL / "L0_nodelta.json"), **_struct_rows(EVAL / "L0_nodelta.json")}
    tick = lambda b: "$\\bullet$" if b else "$\\circ$"
    # A package can carry two distinct advisories (e.g. lodash on two major lines);
    # disambiguate collided names with the advisory id so the audit table never reads
    # as a duplicated row.
    pkg_n = Counter(r["pkg"] for r in L0.values())
    srows = []
    for cve in sorted(L0, key=lambda c: (L0[c]["cls"], L0[c]["pkg"], c)):
        r = L0[cve]
        label = f"{r['pkg']} ({cve})" if pkg_n[r["pkg"]] > 1 else r["pkg"]
        srows.append(f"{label} & {r['cls'].split('-')[0]} & {tick(r.get('success'))} & "
                     f"{tick(NB.get(cve, {}).get('success'))} \\\\")
    sbody = "\n".join(srows)
    # --- command injection modes (audit-derived; see _load_cmdinj_partition) ---
    part = _load_cmdinj_partition()
    if part:
        # tab:appcmd lists ALL materialized command-injection cases so no case is
        # hidden; the 6 carrying a caveat (4 quarantined, 1 CWE-94 mislabel, 1
        # pilot-only) are excluded from the 22-case headline, not from this listing.
        mrows = [(v["pkg"], v["mode"]) for v in part.values()
                 if v.get("member", "clean") in CMDINJ_FULL]
    else:
        mrows = []
        for sig in _load_cmdinj_sigs():
            sec = [ln for ln in sig.get("delta", []) if is_security_guard(ln)]
            m = ("A" if _sink_swap(sig) else "B" if sec
                 else "C" if _sink_absent(sig) else "C")
            mrows.append((sig.get("package", "?"), m))
    mbody = "\n".join(f"{p} & {m} \\\\" for p, m in sorted(mrows))
    return (
        "% appendix:per-case -- build_results_tables.py (re-run after top-up)\n"
        "\\begin{tabular}{llcc}\n\\toprule\n"
        "Package & Class & L0 & $\\overline{\\Delta}$ \\\\\n\\midrule\n"
        f"{sbody}\n\\bottomrule\n\\end{{tabular}}\n\n"
        "\\medskip\n\n"
        "\\begin{tabular}{ll}\n\\toprule\n"
        "Command-injection package & Mode \\\\\n\\midrule\n"
        f"{mbody}\n\\bottomrule\n\\end{{tabular}}\n")


TABLES = {
    "tab:per-case": table_per_case,
    "tab:dataset": table_dataset,
    "tab:ladder": table_ladder,
    "tab:scale-deconf": table_scale_deconf,
    "tab:deconf-combined": table_deconf_combined,
    "tab:callshape": table_callshape,
    "tab:cmdinj": table_cmdinj,
}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", help="write all tables to this .tex file")
    ap.add_argument("--only", help="comma list of table labels to emit")
    args = ap.parse_args()
    want = args.only.split(",") if args.only else list(TABLES)
    out = []
    for label in want:
        fn = TABLES.get(label.strip())
        if not fn:
            print(f"! unknown table {label}")
            continue
        out.append(f"%% ===== {label} =====\n{fn()}")
    text = "\n".join(out)
    print(text)
    if args.write:
        Path(args.write).write_text(text, encoding="utf-8")
        print(f"\n[written] {rel(args.write)}")


if __name__ == "__main__":
    main()
