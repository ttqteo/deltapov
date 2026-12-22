#!/usr/bin/env python3
"""PyPI paired de-confounding: the delta-aware vs delta-blind contrast (tab:xeco).

    python -m scripts.tables.pypi_paired_report

Two PyPI class-pollution runs exist and they do not report the same count, so this
script prints both and says which is which.

  1. The three-arm alphabet probe (results/pypi/classpoll_3arm_20260707.log), run on
     four subjects with three blind alphabets:
       aware     -- the guard-delta's own alphabet, derived from the patch
       strawman  -- a generic non-dunder key list; not a fair control, and it confirms
                    nothing, which is the point: a blind arm must be given the
                    canonical alphabet an attacker already knows
       fair      -- the canonical dunder gateway alphabet, never the patch
     Under a fair alphabet restricted to attribute-walk dunders, deepdiff looks
     delta-dependent; the paper reports that sensitivity explicitly.

  2. The paired run (results/pypi/classpoll_paired.json), which supersedes it: five
     subjects, two arms, the canonical alphabet widened to include the
     function-``__globals__`` gateway that a Python attacker also already knows.
     All five confirm in both arms.

  3. The path-traversal pair on mako (results/pypi/pathtrav_deconf_mako_20260708.log),
     the same aware vs fair-blind contrast on one CWE-22 subject.

An earlier version of the paper reported the three class-pollution subjects with
disjoint mechanisms (pydash, deepdiff, mesop) in tab:xeco, the conservative subset of
the paired run. The paper reports all five together with mako: six advisories,
both arms confirming all six.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from scripts._paths import ROOT
PAIRED = ROOT / "results" / "pypi" / "classpoll_paired.json"
THREE_ARM = ROOT / "results" / "pypi" / "classpoll_3arm_20260707.log"
MAKO = ROOT / "results" / "pypi" / "pathtrav_deconf_mako_20260708.log"
DISJOINT_SUBSET = {"pydash", "deepdiff", "mesop"}


def mako_pair() -> dict:
    """{arm: confirmed} from the verdict lines of the mako path-traversal log."""
    if not MAKO.exists():
        return {}
    out = {}
    for line in MAKO.read_text(encoding="utf-8", errors="ignore").splitlines():
        m = re.match(r"\s*(aware|fair-blind)\s*:\s*vuln=.*->\s*(\w+)", line)
        if m:
            out[m.group(1)] = m.group(2) == "CONFIRMED"
    return out


def three_arm() -> dict:
    """{cve: {arm: confirmed}} parsed from the three-arm log."""
    if not THREE_ARM.exists():
        return {}
    out: dict = {}
    cve = arm = None
    for line in THREE_ARM.read_text(encoding="utf-8", errors="ignore").splitlines():
        m = re.match(r"#+\s*((?:CVE|GHSA)[-\w]+)\s*\[(\w+)\]", line)
        if m:
            cve, arm = m.group(1), m.group(2)
            continue
        if "PIPELINE VERDICT" in line and cve:
            out.setdefault(cve, {})[arm] = "CONFIRMED" in line
    return out


def main() -> int:
    if not PAIRED.exists():
        print("results/pypi/classpoll_paired.json missing")
        return 1
    paired = json.loads(PAIRED.read_text(encoding="utf-8"))
    rows = paired["rows"]
    arms = three_arm()

    print("Paired run (authoritative) -- results/pypi/classpoll_paired.json\n")
    print(f"{'case':<18}{'package':<16}{'aware':<8}{'blind':<8}{'de-conf':<9}in tab:xeco")
    for r in rows:
        pkg = r["package"]
        print(f"{r['cve']:<18}{pkg:<16}"
              f"{'yes' if r['aware']['differential'] else 'no':<8}"
              f"{'yes' if r['fair_blind']['differential'] else 'no':<8}"
              f"{'yes' if r['de_confounded'] else 'no':<9}"
              f"{'yes' if pkg in DISJOINT_SUBSET else 'no'}")
    n = len(rows)
    dc = sum(1 for r in rows if r["de_confounded"])
    sub = [r for r in rows if r["package"] in DISJOINT_SUBSET]
    print(f"\n  de-confounded: {dc}/{n}"
          f"   |   tab:xeco subset: {sum(1 for r in sub if r['de_confounded'])}"
          f"/{len(sub)}")

    mako = mako_pair()
    if mako:
        both = mako.get("aware", False) and mako.get("fair-blind", False)
        print("\nPath-traversal pair -- pathtrav_deconf_mako_20260708.log\n")
        print(f"{'mako':<34}{'yes' if mako.get('aware') else 'no':<8}"
              f"{'yes' if mako.get('fair-blind') else 'no':<8}{'yes' if both else 'no'}")
        print(f"\n  PyPI advisories, both arms confirm: {dc + both}/{n + 1}   (paper: six)")

    if arms:
        print("\nEarlier three-arm alphabet probe -- classpoll_3arm_20260707.log\n")
        print(f"{'case':<18}{'aware':<8}{'strawman':<10}{'fair':<8}")
        for cve, a in sorted(arms.items()):
            fmt = lambda k: ("yes" if a[k] else "no") if k in a else "-"
            print(f"{cve:<18}{fmt('aware'):<8}{fmt('strawman'):<10}{fmt('fair'):<8}")
        print("\n  The strawman arm confirms nothing: a blind control given a generic")
        print("  key list is not a fair control. The fair arm, restricted to")
        print("  attribute-walk dunders, loses deepdiff -- the alphabet sensitivity the")
        print("  earlier text reports. The paired run widens it to the function-__globals__")
        print("  gateway, which is equally textbook, and deepdiff confirms blind again.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
