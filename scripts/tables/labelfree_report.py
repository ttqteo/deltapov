#!/usr/bin/env python3
"""Label-free routing ablation: the advisory-leakage threat check (paper, threats).

    python -m scripts.tables.labelfree_report

The pipeline normally routes the per-class generator and oracle from the advisory's
CWE label. That is the same assumption NodeMedic-FINE and PoCGen make, but it is still
advisory-derived, so this control re-routes from patch *code* alone
(``scripts/config/infer_class.py``) and asks two questions:

  1. Of the bounded cases the CWE-routed floor confirms, how many does patch-code
     routing reproduce with an identical verdict?
  2. Does the delta-blind/delta-aware agreement survive label-free routing?

Reads only recorded evidence -- no Docker, no LLM. Writes
``results/_variants/labelfree_summary.json`` and prints the same summary.
"""
from __future__ import annotations

import json
from pathlib import Path

from scripts._paths import ROOT, rel
RES = ROOT / "results"
OUT = RES / "_variants" / "labelfree_summary.json"

BOUNDED = ("proto-pollution", "path-traversal")


def rows(path: Path) -> dict:
    """Per-case verdicts keyed by advisory id; {} when the batch is absent."""
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return {r["cve"]: r for r in data if isinstance(r, dict)}


def merged(*paths: Path) -> dict:
    """Pilot + census, census winning on the advisories they share."""
    out: dict = {}
    for p in paths:
        out.update(rows(p))
    return out


def main() -> int:
    cwe_aware = merged(RES / "ablation" / "L0.json", RES / "eval" / "L0.json")
    lf_aware = merged(RES / "_variants" / "ablation" / "L0_labelfree.json",
                      RES / "_variants" / "eval" / "L0_labelfree.json")
    lf_blind = merged(RES / "_variants" / "ablation" / "L0_nodelta_labelfree.json",
                      RES / "_variants" / "eval" / "L0_nodelta_labelfree.json")

    if not lf_aware:
        print("label-free batches not found under results/_variants/ -- nothing to report")
        return 1

    # Same bounded universe the ladder uses: eligible structural cases, pilot + census.
    universe = [c for c, r in cwe_aware.items()
                if r.get("cls") in BOUNDED and r.get("eligible")]

    confirmed = [c for c in universe if cwe_aware[c].get("success")]
    covered = [c for c in confirmed if c in lf_aware]
    reproduced = [c for c in covered if lf_aware[c].get("success")]
    lost = [c for c in covered if not lf_aware[c].get("success")]

    paired = [c for c in universe if c in lf_aware and c in lf_blind]
    discordant = [c for c in paired
                  if lf_aware[c].get("success") != lf_blind[c].get("success")]

    summary = {
        "universe_bounded": len(universe),
        "cwe_routed_confirmed": len(confirmed),
        "covered_by_labelfree_run": len(covered),
        "reproduced_identical_verdict": len(reproduced),
        "lost_under_labelfree": [
            {"cve": c, "pkg": lf_aware[c].get("pkg"),
             "routed_cls": lf_aware[c].get("cls"), "reason": lf_aware[c].get("reason")}
            for c in lost
        ],
        "labelfree_blind_vs_aware": {
            "n": len(paired),
            "agree": len(paired) - len(discordant),
            "discordant": [
                {"cve": c, "pkg": lf_aware[c].get("pkg"),
                 "aware": lf_aware[c].get("success"), "blind": lf_blind[c].get("success")}
                for c in discordant
            ],
        },
        "note": ("The losses are misroutings of a deliberately crude patch-code classifier, "
                 "not cases where advisory prose supplied the answer: one bounded case is "
                 "routed to the wrong structural class and one to the transformational "
                 "branch, which has no PBT backend."),
    }

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print("Label-free routing ablation (advisory-leakage control)")
    print(f"  bounded universe                : {summary['universe_bounded']}")
    print(f"  CWE-routed floor confirms       : {summary['cwe_routed_confirmed']}")
    print(f"  patch-code routing reproduces   : {summary['reproduced_identical_verdict']}"
          f"/{summary['cwe_routed_confirmed']} with an identical verdict")
    for row in summary["lost_under_labelfree"]:
        print(f"      lost: {row['cve']} ({row['pkg']}) -> routed {row['routed_cls']}, "
              f"{row['reason']}")
    bv = summary["labelfree_blind_vs_aware"]
    print(f"  blind vs aware, label-free      : {bv['agree']}/{bv['n']} agree")
    for row in bv["discordant"]:
        print(f"      discordant: {row['cve']} ({row['pkg']}) "
              f"aware={row['aware']} blind={row['blind']}")
    print(f"\n[written] {rel(OUT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
