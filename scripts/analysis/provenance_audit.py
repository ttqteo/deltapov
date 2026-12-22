#!/usr/bin/env python3
"""Regenerate the provenance audit: advisory.package vs the repo in fix_commit.

    python -m scripts.analysis.provenance_audit

For every row of dataset/npm/index.csv, parse the repository out of the fix_commit
URL and compare it with the advisory package under name normalisation (lowercase,
strip non-alphanumerics, either name may contain the other). A mismatch is a signal
to verify by hand, NOT evidence of contamination: the repo legitimately differs from
the package name for monorepos, ``node-X`` mirrors and scoped packages. The hand
triage of each flag lives in results/provenance_audit.md; this script recomputes the
counts and the flag set that triage is written against, so the report cannot drift
from the shipped corpus.

Deliberately compares the package against the repository NAME only, not the owner:
owner matching would silently clear real mismatches (a package published from an
organisation of the same name whose repo is called something else).

Read-only. Prints markdown to stdout.
"""
from __future__ import annotations

import csv
import re
import sys
from collections import Counter
from pathlib import Path

from scripts._paths import ROOT, rel
INDEX = ROOT / "dataset" / "npm" / "index.csv"
PARTITION = ROOT / "results" / "cmdinj_partition.tsv"

QUARANTINE_TAG = "provenance-quarantined"


def norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def repo_of(url: str) -> str | None:
    """Repository name out of a GitHub fix-commit URL, or None if it has no repo."""
    m = re.search(r"github\.com/([^/]+)/([^/]+)", url or "")
    return m.group(2) if m else None


def flagged_rows(rows: list[dict]) -> list[dict]:
    """Rows whose advisory package does not match the fix-commit repository name."""
    out = []
    for r in rows:
        repo = repo_of(r["fix_commit"])
        pkg = norm(r["package"])
        if not repo or not pkg:
            continue
        if pkg not in norm(repo) and norm(repo) not in pkg:
            out.append({**r, "repo": repo})
    return out


def partition_quarantined() -> list[tuple[str, str]]:
    """(entry, package) rows the command-injection partition tags as quarantined."""
    if not PARTITION.exists():
        return []
    out = []
    for line in PARTITION.read_text(encoding="utf-8").splitlines():
        if line.startswith("#") or not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) >= 4 and parts[3].strip() == "quarantined":
            out.append((parts[0].strip(), parts[1].strip()))
    return out


def main() -> int:
    if not INDEX.exists():
        print(f"missing {rel(INDEX)}", file=sys.stderr)
        return 2
    rows = list(csv.DictReader(INDEX.open(encoding="utf-8-sig")))
    flags = flagged_rows(rows)
    by_class = Counter(r["vuln_type"] for r in rows)
    flag_class = Counter(r["vuln_type"] for r in flags)
    quar_class = Counter(r["vuln_type"] for r in flags if QUARANTINE_TAG in (r["exclusion_reason"] or ""))

    print(f"## Overall result ({len(rows)} entries)\n")
    print("| class | entries | flagged | provenance-quarantined |")
    print("|---|---:|---:|---:|")
    for cls in sorted(by_class):
        print(f"| {cls} | {by_class[cls]} | {flag_class[cls]} | {quar_class[cls]} |")
    print(f"| **total** | **{len(rows)}** | **{len(flags)}** | **{sum(quar_class.values())}** |")

    print("\n## Flagged entries\n")
    print("| entry | package | fix-commit repo | class | disposition |")
    print("|---|---|---|---|---|")
    for r in sorted(flags, key=lambda r: (r["vuln_type"], r["entry"])):
        quarantined = QUARANTINE_TAG in (r["exclusion_reason"] or "")
        print(f"| {r['entry']} | {r['package']} | {r['repo']} | {r['vuln_type']} | "
              f"{'quarantined' if quarantined else 'benign (triaged by hand)'} |")

    missing = [(e, p) for e, p in partition_quarantined()
               if e not in {r["entry"] for r in flags}]
    if missing:
        print("\n## Quarantined in the partition but not flagged here\n")
        index_pkg = {r["entry"]: r["package"] for r in rows}
        for entry, pkg in missing:
            print(f"- `{entry}` (partition package `{pkg}`): `index.csv` carries it as "
                  f"`{index_pkg.get(entry, 'no row')}`, which matches its fix-commit repo, "
                  f"so the name comparison does not flag it. This is the relabelling "
                  f"`results/CLAIMS.md` records as Known discrepancy 9.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
