"""Paired de-confounding over the class_pollution PyPI cases that run end-to-end.

The paper's cross-ecosystem claim ("the npm redundancy transfers: delta-blind ==
delta-aware on bounded classes") rested on 4 paired cases. This raises that N using
the packages that already have a working witness template — no new, possibly-flaky
materialization. For each case both arms run under the SAME Docker oracle:

  aware : PLAN extracts the guard-delta dunders from patch.diff (delta-aware).
  fair  : PLAN is denied the patch and given the canonical dunder gateway alphabet
          (--blind-fair) — the counterpart of npm's canonical-gadget delta-blind.

A case is "de-confounded" when BOTH arms confirm the differential PoV (triggers on
the vulnerable version, blocked on the fix): the patch was not needed for coverage.

Run from the repository root:
    python -m deltapov.pypi_probe.run_classpoll_paired
"""
import contextlib
import io
import json
import sys
from pathlib import Path

from deltapov.pypi_probe import pypi_pipeline as pp

# class_pollution cases with a package-specific witness known to fire end-to-end.
CASES = ["CVE-2023-26145", "CVE-2025-30358", "CVE-2025-58367",
         "CVE-2025-24370", "CVE-2026-34445"]

_OUT = Path(__file__).resolve().parents[2] / "results" / "pypi"


def _quiet(fn, *a, **k):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*a, **k)


def run_arm(entry: Path, blind_fair: bool):
    adv, alphabet = _quiet(pp.plan, entry, blind_fair=blind_fair)
    witness, _ = _quiet(pp.implement, adv, alphabet)
    v, _ = _quiet(pp.execute, adv["package"], adv["version"], witness, "vuln")
    f, _ = _quiet(pp.execute, adv["package"], adv["fixed_version"], witness, "fix")
    return {"vuln": v, "fix": f, "pov": v == "SUCCESS",
            "differential": v == "SUCCESS" and f != "SUCCESS", "alphabet_size": len(alphabet)}


def main() -> int:
    rows = []
    for cve in CASES:
        entry = pp.DATASET / cve
        if not entry.exists():
            print(f"skip {cve}: no entry"); continue
        adv = json.loads((entry / "advisory.json").read_text(encoding="utf-8"))
        print(f"[{cve}] {adv['package']} {adv['version']} -> {adv['fixed_version']} ...", flush=True)
        aware = run_arm(entry, blind_fair=False)
        fair = run_arm(entry, blind_fair=True)
        deconf = aware["differential"] and fair["differential"]
        rows.append({"cve": cve, "package": adv["package"],
                     "vuln_version": adv["version"], "fixed_version": adv["fixed_version"],
                     "aware": aware, "fair_blind": fair, "de_confounded": deconf})
        print(f"    aware diff={aware['differential']}  fair-blind diff={fair['differential']}  "
              f"-> de-confounded={deconf}", flush=True)

    n = len(rows)
    n_aware = sum(r["aware"]["differential"] for r in rows)
    n_fair = sum(r["fair_blind"]["differential"] for r in rows)
    n_deconf = sum(r["de_confounded"] for r in rows)
    summary = {"n_cases": n, "aware_differential": n_aware,
               "fair_blind_differential": n_fair, "de_confounded": n_deconf, "rows": rows}
    _OUT.mkdir(parents=True, exist_ok=True)
    (_OUT / "classpoll_paired.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    md = ["# PyPI class_pollution — paired de-confounding (delta-aware vs fair delta-blind)\n",
          f"{n} class_pollution cases run end-to-end, both arms under the same Docker oracle.\n",
          "| case | package | aware PoV | aware diff | fair-blind PoV | fair-blind diff | de-confounded |",
          "|------|---------|-----------|------------|----------------|-----------------|---------------|"]
    for r in rows:
        a, f = r["aware"], r["fair_blind"]
        md.append("| %s | %s | %s | %s | %s | %s | %s |" % (
            r["cve"], r["package"],
            "✓" if a["pov"] else "·", "✓" if a["differential"] else "·",
            "✓" if f["pov"] else "·", "✓" if f["differential"] else "·",
            "**yes**" if r["de_confounded"] else "no"))
    md.append("")
    md.append(f"Differential PoV: **aware {n_aware}/{n}**, **fair delta-blind {n_fair}/{n}**. "
              f"**De-confounded (both arms confirm): {n_deconf}/{n}.**\n")
    md.append("De-confounded means the patch was not needed for coverage — the canonical "
              "dunder gateway alphabet reaches the same differential PoV. This is the PyPI "
              "analog of the npm L0 == L0_nodelta result.\n")
    (_OUT / "classpoll_paired.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))
    print(f"\n[written] {_OUT/'classpoll_paired.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
