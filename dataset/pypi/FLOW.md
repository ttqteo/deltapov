# FLOW: how to build the PyPI dataset (reproducible)

> A 5-step process from a public advisory to a runnable entry, plus how to extend it. All tools
> live in this folder. Run commands from the repo root `<REPO>`.

## 0. Feasibility criteria (what makes a case "usable")

An entry enters the set when it satisfies ALL of:
1. **CWE matches a target regime** (1321 class-poll · 94 code-inj · 78 cmd-inj · 22 path-trav).
2. **Has a concrete fixed-version** + an existing **fix-COMMIT** (to build `patch.diff`).
3. **Has a stable vuln-version** that installs (highest release, no pre-release, below the patched one).
4. **Fix is in Python** (not the TypeScript/Rust of a multi-language repo).
5. **Patch is a compact guard** (1-3 source files; excludes multi-file/restructure/large-diff).
6. **(class-pollution) genuine dunder**: vetted by hand, since CWE-1321/915 is often mis-tagged.

## 1. Discovery: list candidates per regime

```bash
python dataset/pypi/discover_candidates.py
```

- Query the GitHub Advisory DB REST API: `api.github.com/advisories?ecosystem=pip&cwes=<id>&type=reviewed`.
- Keep a case: reviewed + has `first_patched_version` + has a fix-commit reference + package not already in the set.
- Emit `candidates_<regime>.tsv` (columns: feasible, have, ghsa, cve, package, patched, commit, range),
  feasible first.
- **Real measured ceiling:** class-poll (CWE-1321+915) ~5-6 feasible; code/cmd/path (CWE-94/78/22) 100+ each.

  - class_pollution    feasible   5 /  15
  - code_injection     feasible  86 / 225
  - command_injection  feasible  30 / 114
  - path_traversal     feasible 190 / 42
## 2. Select candidates

```bash
# show feasible (=1) and not-yet-present (have=0) per regime
awk -F'\t' 'NR>1 && $1==1 && $2==0 {print $4, $5}' dataset/pypi/candidates_command_injection.tsv
```

- code/cmd/path: take from the top of the list (prefer reputable packages: ansible, cookiecutter, airflow, gdown…).
- **class-pollution: MUST vet by hand**; open `patch.diff` and check whether it is a dunder inject (`setattr`/`__class__`/
  `__dict__` + guard). Zope `__allow_access_to_...__`, jQuery mirror, package restructure = **exclude**.

## 3. Materialize: build the entry

```bash
python dataset/pypi/materialize_candidate.py CVE-2022-24065 CVE-2026-40491 ...
```

For each id: infer the vuln-version = highest stable release below the patched one (PyPI JSON API + packaging), fetch
`<commit>.diff` → `patch.diff`, write `advisory.json` + `oracle.json` (stub: sink = the main patched file).
Print **quality flags** to filter weak cases:
- `NO-PYTHON-FILE` (fix in JS/TS/Rust of a multi-language repo, not analyzable) · `MULTI-FILE(n)` n>3 ·
  `LARGE-DIFF(k)` >40k · `NO-SOURCE` (patch is tests/docs only) · `NO-VERSION-BELOW-PATCHED` (mis-ecosystem
  package not on PyPI).

## 4. Prune flagged cases

```bash
rm -rf dataset/pypi/CVE-XXXX-YYYYY   # MULTI-FILE / LARGE / NO-SOURCE / NO-VERSION case
```

## 5. Verify install: final feasibility gate

```bash
# export pkg==vuln for the whole set then pip download --no-deps on py3.11
python - <<'PY'
import json, pathlib
base = pathlib.Path("dataset/pypi")
for adv in sorted(base.glob("CVE-*/advisory.json")):
    a = json.loads(adv.read_text(encoding="utf-8"))
    if a["version"]: print(f"{a['package']}=={a['version']}")
PY
# pipe the list into: docker run -i --rm python:3.11-slim sh -c 'while read s; do
#   pip download --no-deps -q --dest /tmp/dl "$s" && echo OK $s || echo FAIL $s; done'
```

A FAILing case (deps/wheel won't install on py3.11) → drop if the regime already has a surplus, or try a different Python.

## Current status

37 install-verified entries: class-poll 5 · code-inj 10 · cmd-inj 11 · path-trav 11. Details + package
list: `README.md`.

## Outstanding / next steps (future work)

1. Refine `oracle.json` per case (currently a stub sink=patched-file) when building the witness.
2. Write the PBT witness for **code/command-injection + path-traversal** (`witness_templates.py` currently
   only has class_pollution), to run the 3-arm de-confounding (aware / strawman / fair-blind) on the remaining
   3 regimes.
3. Per-regime SAT-census (`pypi_sat_census.py` extended): count distinguishing models vs npm.

## Provenance note (for the project's threats section)

A convenience sample from the GitHub Advisory DB; each case's provenance is real but the selection is not
systematic (not a citable SecBench.js/PoCGen). class-pollution being sparse (ceiling ~5) is a property of the
language, not a sampling omission; report the natural distribution, do not force balance.

---

## Flow to build the PyPI dataset (summary)

**Step 0. "usable case" criteria:** CWE matches a regime · has a fixed-version + fix-commit · has a stable vuln-version · **fix is in Python** · patch is a compact guard (1-3 files) · (class-poll) genuine dunder.

**Step 1. Discovery** (`discover_candidates.py`):
Query the GitHub Advisory DB API by CWE → filter cases with a fix-commit + patched-version + new package → emit `candidates_<regime>.tsv`. Measured ceiling: class-poll ~5-6, while code/cmd/path are 100+ each.

**Step 2. Select:** take feasible cases from the top of the list; **class-poll must be vetted by hand** (open the patch and check whether it is a dunder inject).

**Step 3. Materialize** (`materialize_candidate.py CVE-…`):
Infer the stable vuln-version + fetch `<commit>.diff` → write the entry, with **quality flags** (NO-PYTHON-FILE / MULTI-FILE / LARGE-DIFF / NO-SOURCE / NO-VERSION).

**Step 4. Prune** flagged cases.

**Step 5. Verify install:** `pip download --no-deps` the vuln-version on py3.11; drop cases that fail.

## Result (37 cases, verified)

| Regime | n |
| --- | --- |
| class_pollution | **5** (real genuine ceiling) |
| code_injection | 10 |
| command_injection | 11 |
| path_traversal | 11 |

All 37 cases: have `advisory.json` + `patch.diff` (from a real fix-commit) + `oracle.json`, install on py3.11, and the patch touches at least 1 `.py` file.

## 3 key points when presenting

1. **The genuine class-pollution ceiling = 5.** The entire GitHub Advisory DB has only ~5 genuine cases (the rest of CWE-1321 is mis-tagged: Zope, jQuery mirror, restructure). This is a language property, not a sampling error, so **do not force numeric balance**.
2. **This is a convenience sample**, not a citable benchmark like npm (SecBench.js/PoCGen) → note it in threats.
3. **Still outstanding (future work):** the oracle is only a stub; **there is no PBT witness for code/cmd-injection + path-traversal** yet; these must be built to run the 3-arm de-confounding on the remaining 3 regimes (currently only class-pollution has a witness).
