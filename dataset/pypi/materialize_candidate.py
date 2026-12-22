"""Materialize a discovered candidate into a dataset/pypi/<CVE>/ entry.

Given a GHSA/CVE id present in one of the candidates_<regime>.tsv files, this:
  1. derives the vulnerable version = highest PyPI release strictly below the
     first_patched_version (PyPI JSON API + packaging.version),
  2. fetches the fix diff from <commit>.diff on GitHub -> patch.diff,
  3. writes advisory.json (concrete version, cwe, vuln_type, fix_commit),
  4. writes a stub oracle.json (sink = primary patched file; refined when the
     witness is built),
  5. prints feasibility warnings (multi-file patch, no version below patched,
     large diff) so weak entries are flagged, not silently accepted.

Install verification is a separate batch step (verify_install.py) to avoid a Docker
start per case. Run:
    python dataset/pypi/materialize_candidate.py GHSA-xxx CVE-xxx ...
"""
from __future__ import annotations

import json
import re
import sys
import urllib.request
from pathlib import Path

from packaging.version import Version, InvalidVersion

HERE = Path(__file__).resolve().parent
CWE = {"class_pollution": "CWE-1321", "code_injection": "CWE-94",
       "command_injection": "CWE-78", "path_traversal": "CWE-22"}


def load_candidates() -> dict[str, dict]:
    rows = {}
    for tsv in HERE.glob("candidates_*.tsv"):
        regime = tsv.stem.replace("candidates_", "")
        lines = tsv.read_text(encoding="utf-8").splitlines()
        hdr = lines[0].split("\t")
        for ln in lines[1:]:
            c = dict(zip(hdr, ln.split("\t")))
            c["regime"] = regime
            for key in (c.get("ghsa"), c.get("cve")):
                if key:
                    rows[key] = c
    return rows


def pypi_versions(pkg: str) -> list[Version]:
    url = f"https://pypi.org/pypi/{pkg}/json"
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            data = json.loads(r.read())
    except urllib.error.HTTPError as e:
        if e.code == 404:      # package not on PyPI (e.g. mis-tagged ecosystem)
            return []
        raise
    out = []
    for v, files in data["releases"].items():
        if not files or all(f.get("yanked") for f in files):
            continue
        try:
            out.append(Version(v))
        except InvalidVersion:
            continue
    return sorted(out)


def vuln_version(pkg: str, patched: str) -> str | None:
    try:
        pv = Version(patched)
    except InvalidVersion:
        return None
    # prefer the highest STABLE release below patched (a pre-release just below, e.g.
    # 2.3.0rc2 for patched 2.3.0, may already carry the fix and is a weak vuln version)
    below = [v for v in pypi_versions(pkg) if v < pv and not v.is_prerelease]
    if not below:
        below = [v for v in pypi_versions(pkg) if v < pv]   # fallback: allow pre-release
    return str(below[-1]) if below else None


def fetch_diff(commit_url: str) -> str:
    with urllib.request.urlopen(commit_url + ".diff", timeout=30) as r:
        return r.read().decode("utf-8", "replace")


def primary_file(diff: str) -> str:
    m = re.search(r"^\+\+\+ b/(.+)$", diff, re.M)
    return m.group(1) if m else "?"


def materialize(cid: str, cands: dict) -> None:
    c = cands.get(cid)
    if not c:
        print(f"[{cid}] not found in any candidates_*.tsv"); return
    pkg, patched, commit, regime = c["package"], c["patched"], c["commit"], c["regime"]
    cve = c.get("cve") or c["ghsa"]
    if not commit:
        print(f"[{cid}] no fix commit ref -> skip"); return
    vuln = vuln_version(pkg, patched)
    warn = []
    if not vuln:
        warn.append("NO-VERSION-BELOW-PATCHED")
    try:
        diff = fetch_diff(commit)
    except Exception as e:
        print(f"[{cid}] diff fetch failed: {e}"); return
    files = re.findall(r"^\+\+\+ b/(.+)$", diff, re.M)
    src_files = [f for f in files if not re.search(r"test|\.md$|\.txt$|CHANGE|docs?/", f, re.I)]
    if not [f for f in src_files if f.endswith(".py")]:
        warn.append("NO-PYTHON-FILE")   # fix is in JS/TS/Rust of a multi-lang repo -> not analyzable
    if len(src_files) > 3:
        warn.append(f"MULTI-FILE({len(src_files)})")
    if len(diff) > 40000:
        warn.append(f"LARGE-DIFF({len(diff)//1000}k)")
    if not src_files:
        warn.append("NO-SOURCE-FILE(tests/docs only)")

    d = HERE / cve
    d.mkdir(exist_ok=True)
    (d / "patch.diff").write_text(diff, encoding="utf-8")
    advisory = {
        "entry_id": f"{pkg}_{vuln or 'unknown'}",
        "cve_id": c.get("cve") or "", "package": pkg, "ecosystem": "PyPI",
        "vuln_type": regime, "cwe_ids": [CWE[regime]],
        "fix_commit": commit, "version": vuln or "", "ghsa_id": c["ghsa"],
        "fixed_version": patched,
        "references": [commit, f"https://github.com/advisories/{c['ghsa']}"],
    }
    (d / "advisory.json").write_text(json.dumps(advisory, indent=2), encoding="utf-8")
    oracle = {"sink": primary_file(diff), "source": f"{c['ghsa']} advisory",
              "note": "auto-materialized; refine sink/oracle when witness is built"}
    (d / "oracle.json").write_text(json.dumps(oracle, indent=2), encoding="utf-8")
    tag = "  ⚠ " + " ".join(warn) if warn else "  OK"
    print(f"[{cve}] {pkg} {vuln}->{patched} ({regime}) files={len(src_files)}{tag}")


def main():
    if len(sys.argv) < 2:
        print(__doc__); return
    cands = load_candidates()
    for cid in sys.argv[1:]:
        materialize(cid, cands)


if __name__ == "__main__":
    main()
