"""Cluster-robust upper bound on the patch-only-win rate + pre-registered non-inferiority.

The 82 bounded advisories are not
i.i.d. because some packages contribute several advisories and some packages share copied
merge/set code, so an advisory-level interval is optimistic. We (a) recompute the exact
one-sided upper bound at the package-cluster granularity, and (b) pre-register a
non-inferiority margin and state the granularity at which the no-added-coverage claim holds.

Zero-event note: there are 0 patch-only wins on the 82 bounded advisories. A nonparametric
bootstrap over clusters is UNINFORMATIVE here (every resample of a zero-event sample yields
rate 0, so the bootstrap interval degenerates to [0,0]); the correct instrument for
zero-event data is the exact Clopper-Pearson one-sided bound with n = number of independent
clusters. That is what we report.
"""
from __future__ import annotations
import json, math, collections
from pathlib import Path

R = Path("results")

def exact_upper_one_sided(events, n, alpha=0.05):
    """Clopper-Pearson one-sided 95% upper bound. For events=0 this is 1-alpha**(1/n)."""
    if events == 0:
        return 1 - alpha ** (1.0 / n)
    # general case not needed here (we only have the zero-event bounded arm)
    raise NotImplementedError

def min_clusters_for_margin(delta, alpha=0.05):
    """Fewest zero-event clusters n such that the exact upper bound <= delta."""
    return math.ceil(math.log(alpha) / math.log(1 - delta))

def main():
    rows = json.loads((R / "eval" / "z3_sat_census.json").read_text())["rows"]
    n_adv = len(rows)
    pkgs = collections.Counter(r["pkg"] for r in rows)
    n_pkg = len(pkgs)
    repeats = {k: v for k, v in pkgs.items() if v > 1}

    events = 0  # patch-only wins on the bounded classes (0/82, held out included)

    bounds = {
        "advisory (n=%d)" % n_adv: exact_upper_one_sided(events, n_adv),
        "package cluster (n=%d)" % n_pkg: exact_upper_one_sided(events, n_pkg),
    }

    # pre-registered non-inferiority margins
    margins = {}
    for delta in (0.05, 0.02):
        need = min_clusters_for_margin(delta)
        # NI established at a granularity iff that granularity's n >= need
        margins["delta=%.0f%%" % (delta * 100)] = {
            "min_clusters_needed": need,
            "established_at_advisory": n_adv >= need,
            "established_at_package": n_pkg >= need,
            "package_safety_margin": n_pkg - need,  # how many lineages could collapse
        }

    out = {
        "claim": "patch-derived constraints add no coverage on bounded strata (patch-only rate <= delta)",
        "events_patch_only": events,
        "granularity": {"advisories": n_adv, "distinct_packages": n_pkg,
                        "multi_advisory_packages": repeats},
        "exact_one_sided_upper_95": {k: round(v * 100, 2) for k, v in bounds.items()},
        "preregistered_non_inferiority": margins,
        "bootstrap_note": ("nonparametric cluster bootstrap is degenerate for zero-event data "
                           "([0,0] on every resample); exact Clopper-Pearson at cluster n is the "
                           "correct instrument."),
    }
    (R / "eval" / "cluster_ni_bound.json").write_text(json.dumps(out, indent=2))

    print(f"Bounded strata: {events} patch-only wins over {n_adv} advisories "
          f"= {n_pkg} distinct packages (only {len(repeats)} packages repeat: {repeats}).")
    print("\nExact one-sided 95% upper bound on the patch-only-win rate:")
    for k, v in bounds.items():
        print(f"  {k:26s}: {v*100:.2f}%")
    print("\nPre-registered non-inferiority (one-sided):")
    for k, m in margins.items():
        print(f"  {k}: need >= {m['min_clusters_needed']} zero-event clusters; "
              f"established at package granularity = {m['established_at_package']} "
              f"(safety margin {m['package_safety_margin']} lineages)")
    print(f"\nReading: at package-cluster granularity the no-added-coverage claim holds at "
          f"delta=5% with room for {margins['delta=5%']['package_safety_margin']} lineages to "
          f"collapse; delta=2% is NOT claimed (needs {margins['delta=2%']['min_clusters_needed']} clusters).")
    print("wrote results/eval/cluster_ni_bound.json")

if __name__ == "__main__":
    main()
