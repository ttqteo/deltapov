"""Run the PLAN-phase guard-delta (Delta) extraction across the WHOLE 37-case PyPI
dataset and print a per-regime result table. This is the one analysis runnable on every
case without a per-package witness: does the Python-idiom guard regex recover a
guard-delta from each patch, and how does it line up with the de-confounding / taxonomy?

Run:  python -m deltapov.pypi_probe.run_dataset_summary
"""
import json
import re
from collections import defaultdict
from pathlib import Path

DATASET = Path(__file__).resolve().parents[2] / "dataset" / "pypi"

# Dataset-wide survey idiom, a superset of the per-case one:
# deltapov/dte/guard_idiom.py holds both.
from deltapov.dte.guard_idiom import GUARD_PY_SURVEY as GUARD_PY

# de-confounding verdicts already measured (bounded, end-to-end)
DECONF = {
    "CVE-2023-26145": "Delta-redundant (3-arm AGREE)",   # pydash
    "CVE-2025-30358": "Delta-redundant (3-arm AGREE)",   # mesop
    "CVE-2025-58367": "Delta-redundant (3-arm AGREE)",   # deepdiff
    "CVE-2026-41205": "Delta-redundant (3-arm AGREE)",   # mako path-trav
}


def injection_taxonomy():
    tsv = DATASET / "injection_partition.tsv"
    cat = {}
    for ln in tsv.read_text(encoding="utf-8").splitlines()[1:]:
        if ln.startswith("#") or not ln.strip():
            continue
        f = ln.split("\t")
        cat[f[0]] = f[3]
    return cat


def guard_delta(patch: Path):
    added = [l[1:] for l in patch.read_text(encoding="utf-8", errors="replace").splitlines()
             if l.startswith("+") and not l.startswith("+++")]
    return [l.strip() for l in added if GUARD_PY.search(l)]


def main():
    tax = injection_taxonomy()
    by = defaultdict(list)
    for adv_path in sorted(DATASET.glob("CVE-*/advisory.json")):
        a = json.loads(adv_path.read_text(encoding="utf-8"))
        cve, regime = a["cve_id"], a["vuln_type"]
        gd = guard_delta(adv_path.parent / "patch.diff")
        by[regime].append((cve, a["package"], len(gd), gd[:1]))

    order = ["class_pollution", "path_traversal", "code_injection", "command_injection"]
    print("## PLAN-phase guard-delta extraction across the 37-case PyPI dataset\n")
    tot_n = tot_hit = 0
    for regime in order:
        rows = by[regime]
        hit = sum(1 for _, _, n, _ in rows if n > 0)
        tot_n += len(rows); tot_hit += hit
        kind = "bounded (predict Delta redundant)" if regime in ("class_pollution", "path_traversal") \
            else "unbounded (predict Delta necessary-but-unextractable)"
        print(f"### {regime}  [{kind}]   guard-delta extracted: {hit}/{len(rows)}")
        for cve, pkg, n, sample in rows:
            verdict = DECONF.get(cve) or (f"taxonomy {tax.get(cve,'?')}" if regime in
                      ("code_injection", "command_injection") else "")
            s = (sample[0][:52] + "…") if sample else "(no guard-delta line)"
            print(f"    {cve:16} {pkg:18} d={n:<2} {verdict:32} | {s}")
        print()

    print(f"TOTAL guard-delta extracted: {tot_hit}/{tot_n}\n")
    print("## de-confounding / taxonomy roll-up")
    print("  bounded  driven end-to-end : 4/4 Delta-redundant (pydash, mesop, deepdiff, mako)")
    cats = defaultdict(int)
    for c in tax.values():
        cats[c] += 1
    print(f"  unbounded taxonomy (21)    : " + " ".join(f"{k}={v}" for k, v in sorted(cats.items()))
          + "  -> C=0 Delta-usable")
    print("  => crossed boundary transfers: bounded extractable-but-unnecessary,"
          " unbounded necessary-but-unextractable.")


if __name__ == "__main__":
    main()
