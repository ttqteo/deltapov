# dataset/pypi: the PyPI cross-ecosystem dataset (RQ4 / C4)

> **A sibling tree to `dataset/npm/`, never mixed into it.** The npm sandbox hardcodes
> `npm install … && node …` (`deltapov/validator/docker_runner.py`), so PyPI entries cannot
> live in the npm corpus. The two share a parent directory and nothing else: separate
> `index.csv` schemas, separate census denominators, and the npm pipeline never reads this
> tree; it is driven by `deltapov/pypi_probe/`.

This dataset tests **whether the boundary transfers across ecosystems** (RQ4 / C4). It is a
criteria-based sample, not a provenance-audited benchmark like SecBench.js, and the paper
treats it as a directional probe rather than a source of rates.

**Format:** each entry `CVE-XXXX-YYYYY/` has `advisory.json` + `oracle.json` + `patch.diff`
(field `ecosystem: "PyPI"`). Source code is NOT vendored; refetch via `advisory.json.fix_commit`.

## Census (install-verified on Python 3.11)

Regime mapping along the crossed boundary (matching npm: bounded = proto + path):

| Regime | n | Type (predicted Δ) |
|---|---|---|
| class_pollution | 5 | bounded: Δ redundant (census 3 models, transfers) |
| path_traversal | 53 | bounded: Δ redundant (census 4 models, robust at scale) |
| code_injection | 30 | unbounded: Δ needed-but-not-extractable |
| command_injection | 23 | unbounded: Δ needed-but-not-extractable |

**Total 111 cases** (bounded 58 / unbounded 53), scaled 37 → 86 → 111. The table above is the
*funnel census* recorded in `../../deltapov/pypi_probe/results/full_funnel_111.log` and used for the
numbers in the paper. `index.csv` also carries a stricter `included` flag under which four of
these have no `pip`-installable version below the patched one and drop out, leaving 108
(5 / 50 / 31 / 22); both columns are in `index.csv` (`included`, `in_funnel_census`) and the
five disagreeing cases are named in `../../results/CLAIMS.md`. The census
**stays constant** across every N milestone (path-trav is always 4 tokens); the small-universal-space claim is
robust, not a sample artifact. Criteria +
exclusion table: `inclusion_criteria.md`. **Feasibility:** all 86 vuln-versions `pip download` on
`python:3.11-slim`; every patch touches ≥1 `.py` file; every entry has `advisory.json` + `patch.diff`
(real fix-commit) + `oracle.json` (stub).

**class_pollution = GENUINE CEILING 5** (`pydash`, `django-unicorn`, `mesop`, `deepdiff`, `onnx`).
The rest of CWE-1321/915 in the GitHub Advisory DB is mis-tagged (Zope, jQuery mirror, restructure), vetted by hand
& excluded. 5 is the real ceiling of the language, do not force it. Full package list: see the folder + `candidates_*.tsv`.

## Workflow (reproducible, tools in this folder)

1. **Discovery** (`discover_candidates.py`): query the GitHub Advisory DB REST API
   (`api.github.com/advisories?ecosystem=pip&cwes=…`) per CWE; keep reviewed cases that have
   `first_patched_version` + a fix-COMMIT reference + a package not already present; emit `candidates_<regime>.tsv`.
   Measured ceiling: CWE-1321 (class-poll) only ~5-6 feasible; CWE-94/78/22 100+ each.
2. **Materialize** (`materialize_candidate.py <CVE|GHSA>…`): infer the vuln-version = highest **stable**
   release below the patched one (PyPI JSON API), fetch `<commit>.diff` → `patch.diff`, write `advisory.json`
   + `oracle.json`; quality flags (MULTI-FILE / LARGE-DIFF / NO-SOURCE / NO-VERSION) to filter weak cases.
3. **Verify**: `pip download --no-deps` the vuln-version on py3.11 (done: 111/111 pass after pruning).

## ⚠ PROVENANCE: convenience sample, NOT a citable benchmark

Drawn from the **GitHub Advisory Database** (reviewed advisories, fix-in-Python) using **stated-upfront criteria +
a reproducible query** (`inclusion_criteria.md`) + a full exclusion table, so it is a **criteria-based sample**,
no longer "ad-hoc". But it is still **not a curated, provenance-audited benchmark** like SecBench.js 600 /
PoCGen 914 (no baseline + per-case review provenance). npm remains the main corpus for head-to-head numbers;
PyPI carries the **structural** claims (census, taxonomy). class-pollution is sparse (ceiling 5) ⟹ report the natural distribution,
do not force balance.

## Outstanding (future work, not done)

- `oracle.json` is still a stub (sink = main patched file); refine when building the per-regime witness.
- PBT witness for **code/command-injection + path-traversal** (currently `witness_templates.py` only has
  class_pollution); needed to run the 3-arm de-confounding on the remaining 3 regimes.
- A few MULTI-FILE/LARGE flagged cases (compliance-trestle 72k…); re-vet when building the witness.
