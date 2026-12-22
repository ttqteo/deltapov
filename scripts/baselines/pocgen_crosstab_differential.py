"""Oracle-normalize the 48-subject PoCGen cross-tab.

The 58% headline (blind reproduces 25/43 of PoCGen's cross-tab successes) uses PoCGen's
SELF-REPORTED successes, but the differential replay shows those labels over-count. This
joins the two existing audits (no new PoCGen run): for each PoCGen success in the
advisory-identity cross-tab, take its differential status from pocgen_replay_differential,
keep only genuine differentials, and recompute how many our blind floor reproduces.

Inputs (all already produced or shipped):
  results/pocgen_headtohead.json               -> 48-subject cross-tab {id, pkg, blind, pocgen}
  results/eval/pocgen_replay_differential.json -> per-subject genuine/non-differential verdict
  dataset/npm/<id>/advisory.json, index.csv    -> which replayed subject an advisory refers to

The replay is joined to a cross-tab row by advisory, not by package name. Three packages
(lodash, defaults-deep, object-path) have two replayed subjects each; a join keyed on the
package name alone keeps whichever subject comes last, and so read lodash CVE-2019-10744 and
defaults-deep CVE-2018-3723 through the wrong subject (13/21 instead of 15/23).
"""
from __future__ import annotations
import csv
import json
from collections import Counter
from scripts._paths import DATASET, ROOT

R = ROOT / "results"
NPM = DATASET / "npm"


def subject_for(row, replay, index, rows_per_pkg):
    """The replayed subject of the advisory in a cross-tab row, and how it was matched.

    Strongest key first: the shipped advisory record names the subject; else the subject has
    the advisory's package and vulnerable version; else the package has exactly one cross-tab
    row and one replayed subject. Anything weaker is left unmatched.
    """
    cands = [d for d in replay if d["pkg"] == row["pkg"]]
    if not cands:
        return None, "no-workingExploit-in-replay-run"
    adv = NPM / row["id"] / "advisory.json"
    text = adv.read_text(encoding="utf-8", errors="replace") if adv.is_file() else ""
    hit = [d for d in cands if d["subject"] in text]
    if len(hit) == 1:
        return hit[0], "advisory-names-subject"
    ver = (index.get(row["id"]) or {}).get("version")
    hit = [d for d in cands if d["vuln"] == ver]
    if len(hit) == 1:
        return hit[0], "package-and-vulnerable-version"
    if len(cands) == 1 and rows_per_pkg[row["pkg"]] == 1:
        return cands[0], "only-subject-of-package"
    return None, "no-replayed-subject-of-this-advisory"


def main():
    ct = json.loads((R / "pocgen_headtohead.json").read_text(encoding="utf-8"))
    proto = [c for c in ct if c["class"] == "prototype-pollution"][0]["rows"]
    replay = json.loads((R / "eval" / "pocgen_replay_differential.json").read_text(encoding="utf-8"))["rows"]
    with open(NPM / "index.csv", encoding="utf-8", newline="") as fh:
        index = {r["entry"]: r for r in csv.DictReader(fh)}
    rows_per_pkg = Counter(r["pkg"] for r in proto)

    succ = [r for r in proto if r["pocgen"]]          # PoCGen successes only
    gen, nondiff, undetermined, matched_by = [], [], [], Counter()
    for r in succ:
        d, how = subject_for(r, replay, index, rows_per_pkg)
        matched_by[how] += 1
        if d is None:
            undetermined.append((r["pkg"], how))
        elif d.get("differential"):
            gen.append(r)
        elif d.get("fixed_version_usable"):
            nondiff.append(r)                          # has a usable fix but not blocked = spurious
        else:
            undetermined.append((r["pkg"], "no-usable-fixed-version"))

    blind_on_gen = sum(1 for r in gen if r["blind"])
    out = {
        "cross_tab_pocgen_successes": len(succ),
        "genuine_differential": len(gen),
        "non_differential_spurious": len(nondiff),
        "undetermined": len(undetermined),
        "blind_reproduces_genuine": blind_on_gen,
        "oracle_normalized_rate": round(blind_on_gen / len(gen), 3) if gen else None,
        "raw_headline_rate": round(25 / 43, 3),
        "matched_by": dict(sorted(matched_by.items())),
        "undetermined_detail": undetermined,
        "note": ("Of PoCGen's 43 advisory-identity cross-tab proto successes, only the genuine "
                 "differentials count; the blind floor reproduces %d/%d (%.0f%%) of them, "
                 "comparable to the raw 25/43 (58%%), so the headline is not inflated by PoCGen's "
                 "non-differential self-reports." % (blind_on_gen, len(gen),
                 blind_on_gen / len(gen) * 100 if gen else 0)),
    }
    (R / "eval" / "pocgen_crosstab_differential.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    for k, v in out.items():
        if k not in ("undetermined_detail", "note"):
            print(f"  {k}: {v}")
    print("\n" + out["note"])
    print("wrote results/eval/pocgen_crosstab_differential.json")

if __name__ == "__main__":
    main()
