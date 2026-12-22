"""Discover feasible PyPI advisory candidates per regime from the GitHub Advisory DB.

Queries the public GitHub Advisories REST API (ecosystem=pip) per CWE, keeps
reviewed advisories that have (a) a concrete first_patched_version and (b) a fix
COMMIT reference (so a patch.diff is materializable), excludes packages already in
dataset/pypi/, and ranks the rest. Output = candidates_<regime>.tsv for review.

No auth needed (60 req/hr unauthenticated is enough: one request per CWE page).
Run:  python dataset/pypi/discover_candidates.py
"""
from __future__ import annotations

import json
import os
import re
import urllib.request
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
API = "https://api.github.com/advisories"
# Set GITHUB_TOKEN to raise the rate limit from 60 to 5000 req/hour (a read-only PAT is enough).
HEADERS = {"Accept": "application/vnd.github+json", "User-Agent": "advisory-survey"}
if os.environ.get("GITHUB_TOKEN"):
    HEADERS["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]

# regime -> CWE ids (the crossed-boundary map: bounded = class-poll + path-trav; unbounded = injection)
REGIME_CWE = {
    "class_pollution":   ["1321", "915"],   # CWE-1321 proto/class pollution, CWE-915 mass-assign
    "code_injection":    ["94"],            # CWE-94
    "command_injection": ["78"],            # CWE-78
    "path_traversal":    ["22"],            # CWE-22
}
# Fix-pointer kinds, in priority order. commit/pull/compare = a diff can be built
# automatically (feasible); tag = a fix exists but the tag must be resolved first to diff (recorded, not feasible).
FIX_RE = [
    ("commit",  re.compile(r"github\.com/[^/]+/[^/]+/commit/[0-9a-f]{7,40}", re.I)),
    ("pull",    re.compile(r"github\.com/[^/]+/[^/]+/pull/\d+", re.I)),
    ("compare", re.compile(r"github\.com/[^/]+/[^/]+/compare/[^\s\"'>]+", re.I)),
    ("tag",     re.compile(r"github\.com/[^/]+/[^/]+/releases/tag/[^\s\"'>]+", re.I)),
]
MATERIALIZABLE = {"commit", "pull", "compare"}


def existing_packages() -> set[str]:
    pkgs = set()
    for adv in HERE.glob("CVE-*/advisory.json"):
        try:
            pkgs.add(json.loads(adv.read_text(encoding="utf-8"))["package"].lower())
        except Exception:
            pass
    return pkgs


def fetch(cwe: str) -> list[dict]:
    # GitHub REST caps per_page at 100; for more than 100 you must paginate via the Link header.
    out: list[dict] = []
    url = f"{API}?ecosystem=pip&cwes={cwe}&per_page=100&type=reviewed"
    while url:
        req = urllib.request.Request(url, headers=HEADERS)
        with urllib.request.urlopen(req, timeout=30) as r:
            out.extend(json.loads(r.read()))
            link = r.headers.get("Link", "")
        m = re.search(r'<([^>]+)>;\s*rel="next"', link)
        url = m.group(1) if m else None
    return out


def fix_ref(adv: dict) -> tuple[str, str]:
    """Return (url, kind) for the best fix pointer; kind is empty if none.
    Priority commit > pull > compare > tag; scans references + html_url/url."""
    blobs = [ref if isinstance(ref, str) else ref.get("url", "")
             for ref in adv.get("references", [])]
    blobs += [adv.get("html_url", "") or "", adv.get("url", "") or ""]
    for kind, rx in FIX_RE:
        for u in blobs:
            m = rx.search(u or "")
            if m:
                return "https://" + m.group(0), kind
    return "", ""


def main():
    have = existing_packages()
    print(f"already have {len(have)} packages: {sorted(have)}\n")
    summary = {}
    for regime, cwes in REGIME_CWE.items():
        rows = []
        seen_ghsa = set()
        for cwe in cwes:
            try:
                advs = fetch(cwe)
            except Exception as e:
                print(f"  [{regime}] CWE-{cwe} fetch error: {e}")
                continue
            for a in advs:
                if a["ghsa_id"] in seen_ghsa:
                    continue
                seen_ghsa.add(a["ghsa_id"])
                vulns = a.get("vulnerabilities") or []
                if not vulns:
                    continue
                v = vulns[0]
                pkg = (v["package"]["name"] or "").lower()
                patched = v.get("first_patched_version") or ""
                rng = v.get("vulnerable_version_range") or ""
                fix_url, fix_kind = fix_ref(a)
                materializable = fix_kind in MATERIALIZABLE
                feasible = bool(patched) and materializable and pkg not in have
                rows.append({
                    "regime": regime, "ghsa": a["ghsa_id"], "cve": a.get("cve_id") or "",
                    "package": pkg, "patched": patched, "range": rng,
                    "commit": fix_url, "fixtype": fix_kind, "have": pkg in have,
                    "feasible": feasible, "cwes": [c.get("cwe_id") for c in a.get("cwes", [])],
                })
        rows.sort(key=lambda r: (not r["feasible"], not r["commit"], r["package"]))
        out = HERE / f"candidates_{regime}.tsv"
        with out.open("w", encoding="utf-8") as f:
            f.write("feasible\thave\tghsa\tcve\tpackage\tpatched\tfixtype\tcommit\trange\n")
            for r in rows:
                f.write(f"{int(r['feasible'])}\t{int(r['have'])}\t{r['ghsa']}\t{r['cve']}\t"
                        f"{r['package']}\t{r['patched']}\t{r['fixtype']}\t{r['commit']}\t{r['range']}\n")
        n_feas = sum(r["feasible"] for r in rows)
        kinds = defaultdict(int)
        for r in rows:
            kinds[r["fixtype"] or "none"] += 1
        summary[regime] = (len(rows), n_feas, dict(kinds))
        print(f"[{regime:18}] {len(rows):3} advisories, {n_feas:3} feasible (commit/pull/compare+patched+new) -> {out.name}")

    print("\n== SUMMARY (feasible = materializable fix ref [commit/pull/compare] + patched + not-already-in-set) ==")
    for regime, (tot, feas, kinds) in summary.items():
        kstr = " ".join(f"{k}={v}" for k, v in sorted(kinds.items()))
        print(f"  {regime:18} feasible {feas:3} / {tot:3}   [{kstr}]")


if __name__ == "__main__":
    main()
