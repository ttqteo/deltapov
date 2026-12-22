# Provenance audit: advisory.package vs fix_commit repo

> **Purpose:** before locking C3 (and to be sure of C1), check every entry for whether `advisory.package`
> matches the repo in `fix_commit`. A mismatch = a signal to verify (the repo may legitimately differ from the
> package name: monorepo, `node-X`, scoped), NOT evidence of contamination. Mismatched cases are read by hand
> from the patch to classify.
>
> Method: for every entry, parse the repository out of the `fix_commit` URL and compare it with the advisory
> package under name normalisation. Read-only. Regenerate the counts and the flag set with
> `python -m scripts.analysis.provenance_audit`; the hand triage below is written against that output, so
> the report cannot drift from the shipped corpus.

## Overall result (110 entries)

| class | entries | flagged | provenance-quarantined |
|---|---:|---:|---:|
| command_injection | 27 | 5 | 3 |
| path_traversal | 10 | 0 | 0 |
| prototype_pollution | 73 | 3 | 0 |
| **total** | **110** | **8** | **3** |

Neither prototype pollution nor path traversal carries a real contamination: every flag in
those classes is a monorepo or repo-naming artefact, verified from the patch below.
Contamination is localized to command injection.

## Triage of each flagged case

### prototype_pollution: 3 flags, all benign (patch verified)
| CVE | package | repo | why benign |
|---|---|---|---|
| CVE-2020-28281 | set-object-value | react-atomic/react-atomic-organism | patch = `packages/lib/set-object-value/src/index.js`, a **monorepo** |
| CVE-2020-28472 | @aws-sdk/shared-ini-file-loader | aws/aws-sdk-js | patch = `lib/util.js` guard `__proto__` ini; **AWS monorepo**, scoped pkg |
| CVE-2020-28495 | total.js | totaljs/framework | patch = `utils.js` `exports.set` guard proto; the total.js repo is named "framework" |

### command_injection: 5 flags
| CVE | package (label) | repo (fix_commit) | verdict |
|---|---|---|---|
| CVE-2019-10783 | vboxmanage.js | danielgindi/node-vboxmanage | benign (same pkg; patch has `escapeArg`, VBoxManage) |
| CVE-2020-28494 | total.js | totaljs/framework | benign (repo=framework; patch has SUPPORTEDIMAGES) |
| CVE-2018-16462 | diskstats | vincentmorneau/apex-publish-static-files | quarantined (three-package contamination) |
| CVE-2019-10776 | scp | kellyselden/git-diff-apply | quarantined (three-package contamination) |
| CVE-2021-29300 | samsung-remote | ronomon/opened | quarantined (fix_commit and patch are `ronomon/opened`) |

A fourth command-injection subject, `strider-git`, is quarantined in
`results/cmdinj_partition.tsv` but does not appear above. `dataset/npm/index.csv` carries
that advisory (`CVE-2019-10788`) under the package `im-metadata`, which matches its
fix-commit repo `node-im-metadata`, so the name comparison does not flag it; the
relabelling is the pipeline's own and `results/CLAIMS.md` records the resulting count
collision as Known discrepancy 9. Quarantining rather than relabelling was deliberate: the
three-package collision leaves the im-metadata metadata uncertain as well, and `C = 0` is
unchanged either way.

An earlier diagnosis of diskstats and scp read "only the oracle mismatches". That was
wrong: the patch and the `fix_commit` mismatch too, which is why samsung-remote and
strider-git ended up in the same category.

## Where the quarantined cases ship

None of the four ships as a case folder. `results/cmdinj_partition.tsv` carries all four
with `member = quarantined`. `dataset/npm/index.csv` carries three of them with a
`provenance-quarantined` `exclusion_reason`; the fourth is the `CVE-2019-10788` row
described above, whose reason records it as pilot-only. Both the 105-folder and the
110-flow censuses stay reconstructible from those two files.

## Cmd-inj denominator after quarantine

- **LIVE 63-dataset: 23 cases = A=13, B=10, C=0** (verified join in tsv-mode with `dataset/*/advisory.json`).
  im-metadata = pilot-only, outside the 63.
- **Side finding, since resolved.** The command-injection denominator used to differ between artifacts.
  It is now pinned in one place: `results/cmdinj_partition.tsv` carries all 28 materialized cases, each tagged
  with a `member` column, so a single file yields the clean 22 (A=12, B=10), the live 24 (A=13, B=11) and the
  full 28 (A=16, B=12). `scripts/tables/build_results_tables.py` generates `tab:cmdinj` and `tab:appcmd` from it, and
  `results/CLAIMS.md` records which denominator serves which claim. `C = 0` in every subset.

## Contribution impact

- **C1 (strong, quantitative): NOT threatened.** The proto+path set (the 57/57 de-confounding base) has 100% clean
  provenance, 0 real contamination across 83 proto+path entries.
- **C3 (soft, taxonomy): localized contamination, tolerable.** The live cmd-inj set stays clean at 22 to 23 cases
  (depending on strider-git). Headline **C=0 robust** even after dropping every contaminated case (all Mode A/B).
