#!/usr/bin/env python
"""Cross-check every ladder layer's summary JSON against its shipped per-case evidence.

The layer summaries (``results/{ablation,eval}/<LAYER>.json``) are the authoritative
record -- see the pooling rule at the top of ``results/CLAIMS.md``. This script asks
an independent question: does the per-case ``verdict.json``
committed under ``results/{ablation,eval}/<LAYER>/<CVE>_run0/`` agree with it?

It reports three things:

1. every summary-vs-per-case disagreement;
2. a staleness diagnosis -- whether the directory's own ``spec.json`` describes a run
   that cannot belong to the arm the directory is named for, which settles the
   disagreement in favour of the summary;
3. how each pooled ladder column would move if the per-case directories were taken as
   authoritative instead, so the exposure of every column is explicit.

Exit code is always 0: this is a disclosure tool, not a gate. See Known discrepancies
1 and 12 in ``results/CLAIMS.md``.

Usage:
    python -m scripts.analysis.check_percase_consistency
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

from scripts._paths import ROOT
ABL = ROOT / "results" / "ablation"
EV = ROOT / "results" / "eval"

LAYERS = ["L0", "L0_nodelta", "L_dom_rule", "L_dom_llm", "L_cs_rule", "L_cs_llm"]
BOUNDED = ("proto-pollution", "path-traversal")

# The canonical trigger alphabet A_C for prototype pollution. The delta-blind arm
# (L0_nodelta) runs with the patch constraint removed, so its key domain is the full
# set; a spec missing __proto__ cannot have come from that arm.
CANONICAL_PROTO = {"__proto__", "constructor", "prototype"}
CLASS_PREFIX = {"proto-pollution": "proto_pollution_", "path-traversal": "path_traversal_"}


def packages() -> dict:
    idx = ROOT / "dataset" / "npm" / "index.csv"
    if not idx.exists():
        return {}
    with open(idx, encoding="utf-8") as fh:
        return {r["entry"]: r["package"] for r in csv.DictReader(fh)}


def summary(base: Path, layer: str) -> dict:
    """cve -> row, restricted to eligible bounded rows (prototype pollution and path traversal)."""
    path = base / f"{layer}.json"
    if not path.exists():
        return {}
    return {r["cve"]: r for r in json.loads(path.read_text(encoding="utf-8"))
            if r.get("eligible") and r.get("cls") in BOUNDED}


def per_case(base: Path, layer: str, cve: str):
    """run0 verdict plus the spec fields that reveal which arm produced it."""
    d = base / layer / f"{cve}_run0"
    verdict = d / "verdict.json"
    if not verdict.exists():
        return None
    out = {"success": bool(json.loads(verdict.read_text(encoding="utf-8")).get("success"))}
    try:
        spec = json.loads((d / "spec.json").read_text(encoding="utf-8"))
        out["property_id"] = spec.get("property_id")
        out["key_domain"] = spec.get("key_domain")
        out["api"] = (spec.get("target") or {}).get("api")
    except Exception:
        out["property_id"] = out["key_domain"] = out["api"] = None
    return out


def diagnose(layer: str, cls: str, pc: dict) -> str:
    """Why the directory cannot belong to `layer`. Empty string = undetermined."""
    prop = pc.get("property_id") or ""
    if prop and not prop.startswith(CLASS_PREFIX[cls]):
        return f"spec is {prop!r}: wrong vulnerability class for this case"
    if layer == "L0_nodelta" and cls == "proto-pollution":
        dom = pc.get("key_domain")
        if isinstance(dom, list) and dom and not CANONICAL_PROTO.issubset(set(dom)):
            missing = sorted(CANONICAL_PROTO - set(dom))
            return (f"delta-blind arm ran without {', '.join(missing)}: the blind domain "
                    f"is the full canonical set, so this is an ablated-alphabet probe")
    if layer == "L0" and pc.get("api") == "withInheritedProps.set":
        return ("floor given withInheritedProps.set, the call-shape eval_config.py "
                "records must NOT be handed to the floor")
    return ""


def main() -> int:
    pkg = packages()

    print("=" * 96)
    print("1. summary vs shipped per-case verdict.json (run0)")
    print("=" * 96)
    findings, compared = [], 0
    for base, tag in ((ABL, "ablation"), (EV, "eval")):
        for layer in LAYERS:
            for cve, row in sorted(summary(base, layer).items()):
                pc = per_case(base, layer, cve)
                if pc is None:
                    continue
                compared += 1
                if pc["success"] == bool(row.get("success")):
                    continue
                findings.append((tag, layer, cve, row, pc, diagnose(layer, row["cls"], pc)))

    if not findings:
        print("  no disagreements")
    for tag, layer, cve, row, pc, why in findings:
        print(f"  {tag}/{layer:11s} {cve:18s} {pkg.get(cve, '?'):20s} "
              f"summary={str(row.get('success')):5s} dir={str(pc['success']):5s}")
        print(f"      {why if why else 'UNDETERMINED from shipped files'}")
    provable = sum(1 for f in findings if f[5])
    print(f"\n  compared {compared} directories, {len(findings)} disagreements, "
          f"{provable} provably stale, {len(findings) - provable} undetermined")

    print()
    print("=" * 96)
    print("2. exposure: pooled column under each reading (union, de-dup on cve, census wins)")
    print("=" * 96)
    print(f"  {'layer':12s} {'summary (authoritative)':>24s} {'per-case override':>20s}   note")
    for layer in LAYERS:
        merged = {**summary(ABL, layer), **summary(EV, layer)}
        auth = sum(1 for r in merged.values() if r.get("success"))
        alt = 0
        for cve, row in merged.items():
            val = bool(row.get("success"))
            for base in (EV, ABL):                     # census wins, as in the pooling rule
                pc = per_case(base, layer, cve)
                if pc is not None:
                    val = pc["success"]
                    break
            alt += val
        note = "" if auth == alt else f"<-- would read {auth} as {alt}"
        print(f"  {layer:12s} {f'{auth}/{len(merged)}':>24s} {f'{alt}/{len(merged)}':>20s}   {note}")

    print()
    print("  The summaries are authoritative. Columns with no note are corroborated by")
    print("  both sources independently; see Known discrepancies 1 and 12 in CLAIMS.md.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
