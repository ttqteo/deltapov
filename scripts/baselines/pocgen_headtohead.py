"""Head-to-head: our delta-blind deterministic floor vs PoCGen, per-subject, on shared
SecBench.js subjects. Uses PoCGen's PUBLISHED per-advisory results (Zenodo eval_results,
gpt5-mini x3 runs) -- no re-run, no LLM cost. Cross-tabs prototype pollution and command
injection separately.

PoCGen success = their own definition (RunnerResult.exploitSuccessResult non-null,
scripts/runnerResultSummarizer.js:34), majority across the 3 runs.
Our blind = LLM-free, patch-free deterministic floor:
  - proto-poll: results/{ablation,eval}/L0_nodelta.json (cls=proto-pollution)
  - cmd-inj   : results/blind_cmdinj_baseline.json (member=clean, blind.success)

CAVEAT (report it): oracles differ. Ours is a patch-DIFFERENTIAL authoritative replay
(trigger on vuln, blocked on fix); PoCGen only triggers the defect on the vulnerable
version. Not same-oracle; read as "each tool under its own oracle".

Run from deltapov/:  python -m scripts.baselines.pocgen_headtohead
"""
import json
import os
import sys
from pathlib import Path

from scripts._paths import ROOT
from scripts._paths import rel
POC = ROOT.parent / "reference" / "PoCGen" / "eval_results"
RUNS = ["pocgen_gpt5mini_1", "pocgen_gpt5mini_2", "pocgen_gpt5mini_3"]


def load(p):
    try:
        return json.loads(Path(p).read_text(encoding="utf-8"))
    except Exception:
        return []


def build_pocgen_index():
    """advisory -> success (majority of runs); keyed by CVE and by package."""
    bycve, bypkg = {}, {}
    for run in RUNS:
        base = POC / run
        if not base.is_dir():
            continue
        for d in os.listdir(base):
            f = base / d / "RunnerResult_DefaultRefiner.json"
            if not f.exists():
                continue
            r = load(f)
            if not r:
                continue
            adv = r.get("advisory", {}) or {}
            cve = adv.get("cve")
            pkg = (r.get("package") or {}).get("name")
            succ = bool(r.get("exploitSuccessResult"))
            labels = [v.get("label") for v in (r.get("llmIdentifiedVulnerabilityTypes") or [])
                      if isinstance(v, dict)]
            if cve:
                bycve.setdefault(cve, {"succ": [], "ghsa": d, "labels": labels})["succ"].append(succ)
            if pkg:
                bypkg.setdefault(pkg, {"succ": [], "ghsa": d, "labels": labels})["succ"].append(succ)
    return bycve, bypkg


def poc_lookup(bycve, bypkg, cve, pkg):
    hit = (bycve.get(cve) if cve else None) or (bypkg.get(pkg) if pkg else None)
    if not hit:
        return None
    return sum(hit["succ"]) >= (len(hit["succ"]) / 2)      # majority across runs


def crosstab(name, ours, bycve, bypkg):
    """ours: list of (id, pkg, blind_success)."""
    matched = []
    for cid, pkg, blind in ours:
        pc = poc_lookup(bycve, bypkg, cid, pkg)
        if pc is not None:
            matched.append((cid, pkg, blind, pc))
    bb = sum(1 for _, _, b, p in matched if b and p)
    bo = sum(1 for _, _, b, p in matched if b and not p)
    ob = sum(1 for _, _, b, p in matched if not b and p)
    oo = sum(1 for _, _, b, p in matched if not b and not p)
    pocN = sum(1 for _, _, _, p in matched if p)
    ourN = sum(1 for _, _, b, _ in matched if b)
    print(f"\n=== {name} (matched n={len(matched)} of {len(ours)} ours) ===")
    print(f"  both-succeed {bb} | blind-only {bo} | PoCGen-only {ob} | both-fail {oo}")
    print(f"  our blind reproduces {bb}/{pocN} of PoCGen successes "
          f"({100*bb//pocN if pocN else 0}%); our blind total {ourN}, PoCGen total {pocN}")
    return {"class": name, "n": len(matched), "both": bb, "blind_only": bo,
            "pocgen_only": ob, "both_fail": oo, "pocgen_total": pocN, "blind_total": ourN,
            "rows": [{"id": c, "pkg": p, "blind": b, "pocgen": pc} for c, p, b, pc in matched]}


def our_proto():
    out = {}
    for f in ["results/ablation/L0_nodelta.json", "results/eval/L0_nodelta.json"]:
        for r in load(ROOT / f):
            if r.get("cls") == "proto-pollution" and r.get("eligible") is not False:
                cid = r.get("cve") or r.get("cve_id")
                out[cid] = (cid, r.get("pkg"), bool(r.get("success")))
    return list(out.values())


def our_cmdinj():
    rows = load(ROOT / "results/blind_cmdinj_baseline.json")
    out = []
    for r in rows:
        if r.get("member") != "clean":
            continue
        out.append((r.get("entry"), r.get("pkg"), bool((r.get("blind") or {}).get("success"))))
    return out


def main():
    # PoCGen's published run outputs are a separate corpus and are not part of
    # this artifact. Without them every cell scores zero, and writing that out
    # would silently replace the recorded baseline with a table of noughts.
    # Refuse instead: say what is missing and leave the evidence alone.
    if not POC.is_dir():
        print(f"[skip] PoCGen eval_results not found at {POC}", file=sys.stderr)
        print("       results/pocgen_headtohead.json holds the recorded crosstab;"
              " nothing was written.", file=sys.stderr)
        return 2
    bycve, bypkg = build_pocgen_index()
    print(f"PoCGen index: {len(bycve)} by-cve, {len(bypkg)} by-pkg "
          f"(3 runs, success=exploitSuccessResult non-null, majority)")
    results = [crosstab("prototype-pollution", our_proto(), bycve, bypkg),
               crosstab("command-injection", our_cmdinj(), bycve, bypkg)]
    outp = ROOT / "results" / "pocgen_headtohead.json"
    outp.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"\n[written] {rel(outp)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
