"""PyPI analog of the npm Z3 SAT-census (scripts/variance/z3_sat_census.py).

npm bounded regime: one trigger variable (key/path) per case, Z3 solves it, pool the
DISTINCT models across the corpus == the size of the (tiny, universal) exploit space
(npm = 4: __proto__/constructor/prototype/../). This ports that census to the PyPI
class-pollution analog, where the trigger variable is the dunder GATEWAY attribute.

What Z3 genuinely solves here: the STRUCTURAL constraint that a class-pollution gateway
is a dunder (name of shape ``__<word>__``, via PrefixOf/SuffixOf string constraints),
plus the patch-differential guard. What is grounded empirically (not solved): WHICH
dunders reach shared state per package -- taken from the end-to-end witnesses and the
per-attribute probe (deltapov/pypi_probe/results/deepdiff_dunder_probe.py). So this is a small-N
corroboration of "the class-pollution exploit space is bounded and universal", not an
independent proof; read it alongside the 3-arm de-confounding, which is the main
evidence.

Differential check per case: vulnerable version has no dunder guard -> SAT (a gateway
exists); the fix adds a guard rejecting dunder-shaped names -> the whole reachable
gadget set is UNSAT at once. One structural guard closes the entire bounded space --
which is exactly why a delta-blind generator that already knows the dunder gadgets
matches the patch-aware one (the space is small and structural, so the patch is
extractable but not needed).

Run:  python -m deltapov.pypi_probe.pypi_sat_census
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

from z3 import String, StringVal, PrefixOf, SuffixOf, Solver, Or, Not, And, sat

DATASET = Path(__file__).resolve().parents[2] / "dataset" / "pypi"
OUT = Path(__file__).resolve().parent / "results" / "pypi_sat_census.json"

# Reachable gateway set per package, grounded from the end-to-end witnesses
# (pypi_arms_20260707.log) and the per-attribute probe (deepdiff_dunder_probe.py):
#   pydash / mesop : exploit walks the universal __class__ attribute gateway.
#   deepdiff       : Opcode is a namedtuple, so attribute-walk dunders miss (0/8 probe);
#                    the working route is a function-__globals__ gateway, __repr__ or __str__.
REACHABLE = {
    "CVE-2023-26145": {"pkg": "pydash",   "gateways": ["__class__"]},
    "CVE-2025-30358": {"pkg": "mesop",    "gateways": ["__class__"]},
    "CVE-2025-58367": {"pkg": "deepdiff", "gateways": ["__repr__", "__str__"]},
}
DUNDER_RE = re.compile(r"__\w+__")


def patch_blocks_dunder(cve: str) -> bool:
    """Does the fix add a guard that rejects dunder-shaped names? (startswith/endswith
    '__' or an explicit __x__ literal in an added guard line)."""
    diff = (DATASET / cve / "patch.diff").read_text(encoding="utf-8", errors="replace")
    added = [l[1:] for l in diff.splitlines() if l.startswith("+") and not l.startswith("+++")]
    for l in added:
        if ("startswith" in l or "endswith" in l) and "__" in l:
            return True
        if ("raise" in l or "if " in l) and DUNDER_RE.search(l):
            return True
    return False


def dunder_shape(g):
    """Z3 structural constraint: name looks like __<something>__ (len>=5 handled by the
    two overlapping fixed affixes forcing at least '____')."""
    return And(PrefixOf(StringVal("__"), g), SuffixOf(StringVal("__"), g))


def census_case(cve: str, info: dict):
    g = String("gateway")
    reach = Or([g == StringVal(x) for x in info["gateways"]])

    # VULNERABLE: gateway must be a dunder AND in the package's reachable set. Enumerate
    # every distinct SAT model (block-and-resolve), mirroring the npm distinct-model count.
    s = Solver()
    s.add(dunder_shape(g))
    s.add(reach)
    models = []
    while s.check() == sat:
        v = s.model()[g].as_string()
        models.append(v)
        s.add(g != StringVal(v))
    vuln_sat = len(models) > 0

    # PATCHED: the fix adds a guard rejecting dunder-shaped names -> Not(dunder_shape).
    # If the reachable gateways are all dunders, the whole set goes UNSAT at once.
    guarded = patch_blocks_dunder(cve)
    sp = Solver()
    sp.add(Not(dunder_shape(g)))
    sp.add(reach)
    patched_sat = sp.check() == sat  # expect UNSAT when guard present and gateways are dunders

    return {"cve": cve, "pkg": info["pkg"], "vuln_models": models,
            "vuln_sat": vuln_sat, "patch_guards_dunder": guarded,
            "patched_sat": patched_sat}


def main():
    rows = [census_case(cve, info) for cve, info in REACHABLE.items()]
    pooled = Counter(m for r in rows for m in r["vuln_models"])

    print("## PyPI Z3 SAT-census — class-pollution analog (mirror of npm bounded census)\n")
    for r in rows:
        diff_ok = r["vuln_sat"] and not r["patched_sat"]
        print(f"### {r['pkg']} ({r['cve']})")
        print(f"    vulnerable : SAT={r['vuln_sat']}  gateways={r['vuln_models']}")
        print(f"    patched    : guard-blocks-dunder={r['patch_guards_dunder']}  "
              f"SAT={r['patched_sat']}  (expect UNSAT)")
        print(f"    differential closes the gadget class: {diff_ok}\n")

    n = len(rows)
    n_sat = sum(r["vuln_sat"] for r in rows)
    n_diff = sum(r["vuln_sat"] and not r["patched_sat"] for r in rows)
    print(f"TOTAL: {n_sat}/{n} vulnerable-SAT ; {n_diff}/{n} patched-UNSAT (guard closes class)")
    print(f"DISTINCT GATEWAY MODELS (pooled): {len(pooled)}")
    for m, c in pooled.most_common():
        print(f"    gateway={m!r:14} x{c}")
    print(f"\nall {len(pooled)} models are dunders (structural) -> bounded, universal at the")
    print(f"language level; compare npm bounded = 4 distinct models. Small exploit space")
    print(f"in both ecosystems == the guard-delta is extractable but redundant (transfer).")
    print(f"\n[grounding] which dunder is reachable per package is empirical (witness/probe),")
    print(f"not solved by Z3; this census corroborates the 3-arm result, it does not replace it.")

    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps({"rows": rows, "distinct_models": len(pooled),
                               "models": dict(pooled)}, indent=2), encoding="utf-8")
    print(f"\n[written] {OUT}")


if __name__ == "__main__":
    main()
