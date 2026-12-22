# Claims index: paper number to source file

The numbers of the paper, the files they are built from, and the commands that regenerate
them. Read this first when checking a claim. The file inventory with checksums is `SHA256SUMS`.

Start with [The published paper](#the-published-paper). The sections after it were written for
an earlier, longer version of the paper and are kept because they cover more measurements. Labels
such as `tab:ladder`, and "the paper" in the list of discrepancies, refer to that version unless
"the published paper" is named.

**How to read a row.** *Source* is relative to `results/` unless it starts with `../`.
*Regenerate* is run from the repository root with `PYTHONPATH=.`. Rows marked
*(generated)* are produced verbatim by a script; the rest are read directly from the
recorded JSON/TSV.

**The two authoritative floors** are `eval/L0.json` (patch-aware) and
`eval/L0_nodelta.json` (delta-blind), pooled with the 28-case pilot in `ablation/`.
Pooling rule: the analysed bounded universe is the union of the eligible
`proto-pollution` + `path-traversal` rows of `ablation/L0.json` (pilot, 17 bounded) and
`eval/L0.json` (census), de-duplicated on `cve` by taking the census verdict. That union
is 61 cases = 52 prototype pollution + 9 path traversal, the denominator of C1/C2.

Anything this manifest does not cover, or covers with a caveat, is listed under
[Known discrepancies](#known-discrepancies) at the end. That section is
complete: numbers we cannot currently regenerate are named there rather than omitted.

---

## The published paper

`python -m scripts.analysis.check_paper_numbers` recounts the numbers below from the recorded
files and compares them with the paper.

| Paper location | Number | Source |
|---|---|---|
| §4, sets | 141 listed, 37 excluded, 61 development, 21 held-out, 22 command injection | `../dataset/npm/selection_141.csv` |
| §5, baseline | 29 of 52 prototype pollution, 3 of 9 path traversal | `eval/L0.json` + `ablation/L0.json` |
| §5.1, repair figure | 32 without repair; input repair 33 and 32 with the LLM; call repair 26, corrected 34, and 34 with the LLM | `{eval,ablation}/{L0,L_dom_rule,L_dom_llm,L_cs_rule,L_cs_llm}.json`; corrected: `extra_runs_nov/dev/L_cs_rule_keep.json` |
| §5.1, two models and two prompts | 8 of 9 and 5 of 8 in all four combinations | `ablation/L_cs_llm_{gptoss,gemini}{,_exploit}.json` |
| §5.1, two more models | Opus 4.8 35 of 61, DeepSeek V4.1 Flash 34 of 61, no refusal | `extra_runs_nov/dev/L_cs_llm_{opus48,deepseek41}.json` |
| §5.1, constraint table | prototype pollution 12, 12, 4 of 20; path traversal 3, 3, 4 of 8 | `ablation_hyp/comparison.json`, `ablation_hyp/pathtrav/comparison.json` |
| §5.1, the three runs of the LLM constraint | 7, 4 and 8 of 20 | first run (7): `ablation_hyp_run_7of20/`; reported run (4): `ablation_hyp/`; full rerun (8): see Known discrepancy 17 |
| §5.1, input writing | 4 advisories, 20 runs each, verdict changes in 3 | `variance/controlled_variance_groq_t07.json` |
| §5.2, patch constraint | 60 of 61 agree; held-out 0 and 3 of 21; positive control 4 of 9 | `{eval,ablation,holdout_a1}/L0{,_nodelta}.json`; `ablation/{L0_pc_norm,L0_nodelta_pc_crip}.json` |
| §5.2, PyPI | 6 of 6 in both baselines | `pypi/classpoll_paired.json`, `pypi/pathtrav_deconf_mako_20260708.log` |
| §5.3, misses | 15 rejected on replay, 12 without input, 2 in the test setup | `eval/L0.json` + `ablation/L0.json`, `eval/misses_audit.json` |
| §5.3, supplied call | 15 of 19, 8 of them missed by the current baseline | `eval/L_loc_oracle.json` |
| §5.3, call repair on the held-out set | 0 and 1 of 21; corrected 0; Opus 4.8 and DeepSeek V4.1 Flash 1 each | `extra_runs/holdout_a1/`, `extra_runs_nov/holdout/` |
| §5.4, command injection | 6 and 6 of 22, 5 in common | `blind_cmdinj_baseline.json`, `cmdinj_partition.tsv`, `eval/loc_oracle/comparison_cmdinj.json` |
| §5.5, PoCGen | 43 of 48 and 25 reproduced; 19 of 22 and 5 reproduced; 31 of 50 exploits | `pocgen_headtohead.json`, `eval/pocgen_replay_differential.json`, `eval/pocgen_crosstab_differential.json` |
| §5.5, Bullseye | 36 of 52, 11 that the baseline misses, all 36 pass our oracle | `extra_runs/bullseye/` |
| §7, class inferred from the patch | 30 of 32 kept | `_variants/labelfree_summary.json` |
| §7, phase order chosen by an LLM | 25 of 25 runs | `extra_runs/agentic_vs_script_live_multi.json` |

## C1: de-confounding on the bounded classes

| Paper location | Number | Source | Regenerate |
|---|---|---|---|
| `tab:ladder`, `tab:holdout` (pooled row) | floor L0 = **32/61**, delta-blind = **33/61**, agree **60/61** | `eval/{L0,L0_nodelta}.json` + `ablation/{L0,L0_nodelta}.json` | `scripts/tables/build_results_tables.py` *(generated: `tab:deconf-combined`)* |
| `tab:ladder` domain-reflect columns | rule **33/61** (PP 30, path 3), lifts `mpath`; LLM **32/61** (no lift). The paper prints 32 for both | `eval/L_dom_{rule,llm}.json`, `ablation/L_dom_{rule,llm}.json` | `scripts/ablation.py --layer L_dom_rule --eval` (resp. `L_dom_llm`); **see Known discrepancy 13** |
| `tab:ladder` call-shape rule column | rule **26/61** (PP 22, path 4) | `eval/L_cs_rule.json`, `ablation/L_cs_rule.json` | `scripts/ablation.py --layer L_cs_rule --eval`; matches the paper since v5, history in **Known discrepancy 1** |
| `tab:ladder` call-shape LLM column | LLM **34/61** (PP 29, path 5) | `eval/L_cs_llm.json`, `ablation/L_cs_llm.json` | `scripts/ablation.py --layer L_cs_llm --eval` |
| `tab:holdout` pilot row | 17 cases: floor 11, blind 11, LLM 12→13 | `ablation/{L0,L0_nodelta,L_cs_llm}.json` | `scripts/tables/build_results_tables.py` *(generated: `tab:ladder`, pilot)* |
| `tab:holdout` (all three rows) | pilot 17: 11/11; census 49: 26/27; pooled 61: 32/33 | `eval/{L0,L0_nodelta}.json` + `ablation/` | `scripts/tables/build_paper_tables.py tab:holdout` *(generated)* |
| `tab:outcome-cells` | 32 / 0 semi-bounded / 1 blind-only / 28 | `eval/{L0,L0_nodelta}.json` + pilot | `scripts/tables/build_paper_tables.py tab:outcome-cells` *(generated)* |
| `tab:appstruct` | per-case L0 vs blind, all 61 analysed bounded | `eval/{L0,L0_nodelta}.json` + pilot | `scripts/tables/build_results_tables.py` *(generated: `tab:per-case`)* |
| `tab:appheldout` | 21 held out: **0** patch-only, **3** blind-only | `holdout_a1/{L0,L0_nodelta}.json` | `scripts/tables/build_paper_tables.py tab:appheldout` *(generated)*; re-run with `scripts/ablation.py --set a1_boundary --layer L0` |
| §results-ladder, held-out freeze | pre-registered decision rule, run date, frozen config | `holdout_a1/pre_registration.md`, `holdout_a1/tn1_run.log`, `holdout_a1/history.jsonl` | frozen; not regenerated |
| §results-ladder floor-miss audit | 29 misses = **17** oracle-rejected + **8** sink-not-reached + **2** sweep-recovered + **2** harness; **13** carried a canonical gadget (`__proto__`×11, `constructor`×2). The audit file predates the corrected default calls of `mpath` and `set-in`: with the reasons now recorded in the pooled floor (`eval/L0.json` over `ablation/L0.json`) the 29 misses are **15** oracle-rejected (**12** with a canonical gadget) + **12** no-witness (the 8 sink-not-reached, the 2 sweep-recovered, `mpath`, `set-in`) + **2** harness, and this is the split the published paper reports | `eval/misses_audit.json`, `eval/L0.json`, `ablation/L0.json` | read directly; each row carries `reason` + `gadget` + `category` |
| §results-ladder dot-path call-shape | floor **2/7** → sweep **2/7** → LLM **2/7**; floor confirms `dot-object` (path-first `str`) and `keyget` (obj-first `set`) | `eval/L_cs_{rule,llm}.json`, `eval/L_cs_llm_dotpath_*.json` | `scripts/tables/build_results_tables.py` *(generated: `tab:callshape`)*; matches the paper since v5, history in **Known discrepancy 1** |
| §results-ladder 2×2 model × prompt | same case-set in all four cells (8/5 vs rule 8/4) | `ablation/L_cs_llm_{gemini,gptoss}{,_exploit}.json` and the per-case `*_callshape_*` / `*_dotpath_*` variants | `scripts/ablation.py --layer L_cs_llm --model-tag gptoss --prompt-mode exploit` (and the three other cells) |
| §results-honesty seed control | 5 seeds change no verdict on the 17 bounded pilot cases | `ablation/L0_reseed*`, `eval/_ladder_run.log` | `scripts/ablation.py --layer L0_reseed` |
| §results-honesty LLM variance | distinct payload **41/46**, unstable verdict **18/46** | `eval/history.jsonl`, `ablation/history.jsonl` | `scripts/variance/llm_variance.py` |
| `tab:variance-ctrl` | k=20 per case: p̂ 0.45 / 0.00 / 0.50 / 0.80 with Wilson CIs | `variance/controlled_variance_groq_t07.json` | `scripts/variance/controlled_variance.py` |
| §results-ladder `crud-file-server` | confirms 19/20, Wilson [0.76, 0.99] | `variance/controlled_callshape_variance.json` | `scripts/variance/controlled_callshape_variance.py` |

## C2: the usability map

| Paper location | Number | Source | Regenerate |
|---|---|---|---|
| `tab:boundary` | Δ extractable-but-redundant on bounded; unusable on cmd-inj | narrative over `eval/`, `cmdinj_partition.tsv` | n/a |
| `tab:alphabet` canonical row | 3 proto keys / 8 path segments / 6 cmd separators | hard-coded token sets: `deltapov/synthesis/strategies/proto_pollution.py`, `deltapov/synthesis/pbt_reflect.py`, `deltapov/synthesis/strategies/command_inject.py` | `scripts/variance/alphabet_count.py` |
| `tab:alphabet` sufficient row | proto **2** (`__proto__`, `constructor`), path **1** (`../`) | `eval/history.jsonl`, `ablation/history.jsonl` (witness tokens) | `scripts/variance/alphabet_count.py` (prints the table; also writes the regenerated `alphabet_cardinality.md`) |
| §threats SAT census | **82/82** satisfiable, **4** distinct models | `eval/z3_sat_census.json` | `scripts/variance/z3_sat_census.py` |
| §threats A_C membership | **0** guard-deltas block a dangerous key outside `A_C` (51 IN_A_C, 31 structural/ambiguous, 0 OUT_A_C over 82) | `../dataset/npm/<case>/{advisory.json,patch.diff}`: the census reads the shipped guard-deltas directly; its `census_ac_membership.md` write-up is regenerated, not shipped | `scripts/analysis/census_ac_membership.py` (static, no Docker); **see Known discrepancy 2** |
| §threats clustering bound | exact upper bound **3.59 %** (advisory n=82), **3.77 %** (package cluster n=78) | `eval/cluster_ni_bound.json` | `scripts/analysis/cluster_ni_bound.py` |
| §results-predictor | precision **1.000**, recall **0.821**, F1 **0.901**, n=41 (TP 32 / FP 0 / TN 2 / FN 7) | `eval/predictor_confusion.json` | `scripts/analysis/predictor_confusion.py` |
| §threats label-free ablation | **30 of 32** reproduced with an identical verdict; blind vs aware **60/61**, the single discordance again `mpath` | `_variants/labelfree_summary.json`, built from `_variants/{eval,ablation}/L0{,_nodelta}_labelfree.json` | `scripts/tables/labelfree_report.py` *(generated)*; re-run the arms with `scripts/ablation.py --layer L0 --label-free` |
| §results-c2 NodeMedic-FINE baseline | 8/28 on the full cmd-inj set (7 on the clean 22) | `pocgen_headtohead.json` | external tool; verdicts recorded, not re-run here |

## C3: command injection

| Paper location | Number | Source | Regenerate |
|---|---|---|---|
| `tab:cmdinj` | clean 22: A **12** / B **10**; full 28: A **16** / B **12** | `cmdinj_partition.tsv` (24 live rows + 4 quarantined, each with `member`) | `scripts/tables/build_results_tables.py` *(generated)*; **see Known discrepancy 3** |
| `tab:appcmd` | per-case mode for all 28 materialized cases | `cmdinj_partition.tsv` | `scripts/tables/build_results_tables.py` *(generated)* |
| §results-c3 blind control | blind **6/22**, patch-aware **6/22**, **5** shared; blind-only `kill-by-port`, patch-only `get-npm-package-version` | `blind_cmdinj_baseline.json` (27 rows; filter `member == "clean"` for the 22) | `scripts/baselines/blind_cmdinj_baseline.py` |
| `tab:cmdinj-outcome` | 5 / 1 / 1 / 2 reached, 13 localization-censored | `blind_cmdinj_baseline.json` | `scripts/tables/build_paper_tables.py tab:cmdinj-outcome` *(generated)*; `reached` is `false` on the censored rows and unset once a case gets past the reach stage |
| §results-c3 budget effect | blind times out at 90 s (90 516 ms), Δ confirms at 85 750 ms, blind confirms at 180 s (171 172 ms, via `;`) | `efficiency_measurement.json` → `getnpm_budget` | `scripts/analysis/efficiency_measurement.py` |
| §results-c3 flaky patch-aware arm | `kill-by-port` confirms in 1 of 5 repeats | `efficiency_measurement.json` → `killport_flaky` | `scripts/analysis/efficiency_measurement.py` |
| §results-c3 pilot LLM concretization | 4/11 pilot cmd-inj reproduced via LLM | **regenerate to see it**: neither shipped file carries the number. `ablation/L_repair*` holds 3 rows (discrepancy 16) and `corpus/w2_cmdinj_dte.log` is the DTE materialization run, 17 cases with 2 confirmed | `scripts/ablation.py --layer L_repair`, which prints `command-injection: success 4/11` |

## Localization ceilings (Appendix)

| Paper location | Number | Source | Regenerate |
|---|---|---|---|
| `tab:localization` | 29 floor-miss / 19 usable / L0 8 / +oracle **15** / net lift **+7**. The L0 column is the fresh rerun `loc_oracle/L0_fresh_29.json`, which confirms `object-path` CVE-2021-23434 through `withInheritedProps.set`; the pooled floor (32/61) misses that advisory, so measured against the pooled floor **8** of the 15 are still missed, the figure the published paper reports | `eval/L_loc_oracle.json`, `eval/loc_oracle/{comparison,callshape_table}.json`, `eval/loc_oracle/censored.json` (the 10 censored cases, enumerated) | `scripts/ablation.py --layer L_loc_oracle` then `scripts/tables/loc_oracle_report.py` → `eval/loc_oracle/tab_localization.tex` |
| `tab:localization-cmdinj` | **18** reached & confirmed / 0 value-real / 4 unreachable; Δ outside menu **0/22** | `eval/loc_oracle/comparison_cmdinj.json` (meta records model, temp 0, seed 8821345, k=5, 6-token menu), `eval/loc_oracle/case_set_cmdinj.txt` | `scripts/baselines/loc_oracle_cmdinj.py` then `scripts/tables/loc_oracle_cmdinj_report.py`. The scaffold comes from the SecBench.js corpus, which this artifact does not ship; without it the driver refuses (exit 2) rather than writing an all-censored table. |
| `tab:twoaxis` | 28 of 61 bounded (blind floor) and 13 of 22 cmd-inj are localization-limited | the two comparison files above | `scripts/tables/build_paper_tables.py tab:twoaxis` *(generated)*; **see Known discrepancy 10** |
| §app-loc apparatus check | LLM repair recovers a separator 5/5 per case when the menu is blinded | `eval/loc_oracle/positive_control_cmdinj.json` | `scripts/baselines/loc_oracle_cmdinj.py --positive-control <case-list>` |

## Constraint-source ablation (Appendix `tab:hyparm`)

| Paper location | Number | Source | Regenerate |
|---|---|---|---|
| `tab:hyparm` proto row (A = `L0`, M = `L0_nodelta`, B = `L_hyp_llm`) | A **12** / M **12** / B **4** of 20; A-vs-B 9 / 10 / 1; A=M on 20/20. **B is sampled**: the recorded seed pins the property-based harness while the model runs at temperature 0.7, so this cell moves between runs. The first run gave B **7** and A-vs-B 7 / 11 / 2, but the API had rejected 27 of its 100 draws for exceeding the rate limit, so 8 cases had fewer than five draws; a full re-run gave B **8** and A-vs-B 6 / 12 / 2, with `CVE-2018-3723` flipping (Known discrepancy 17). The recorded file is the first run with those 8 cases repeated on 2026-10-05, five clean draws each (same model, temperature, seed and prompt); A, M and A=M were unchanged throughout | `ablation_hyp/comparison.json`; first run in `ablation_hyp_run_7of20/` | `scripts/tables/build_hyp_comparison.py` |
| `tab:hyparm` path row | A **3** / M **3** / B **4** of 8; 0 / 7 / 1 | `ablation_hyp/pathtrav/comparison.json` | `scripts/tables/build_hyp_comparison.py --pathtrav` |
| §app-hyp generator health | 99 of 100 draws runnable, 10 confirming, **0** refusals (73 runnable and 13 confirming before the rate-limited cases were repeated) | `ablation_hyp/comparison.json` → `generator` | same |
| §app-hyp case set | frozen subset, drawn before the runs | `ablation_hyp/case_set.txt`, `ablation_hyp/pathtrav_set.txt` | `scripts/analysis/select_hyp_case_set.py`, which redraws the set from `_variants/eval/L0_census48.json` and reproduces `case_set.txt` byte for byte |
| §app-hyp raw arm | per-draw records, seed 8821345, temp 0.7, prompt `2026-08-09.1` | `ablation_hyp/L_hyp_llm.json`, `ablation_hyp/history.jsonl` | `scripts/ablation.py --layer L_hyp_llm --set hyp20` |

## C4: contemporary tool and PyPI

| Paper location | Number | Source | Regenerate |
|---|---|---|---|
| §results-c4 cross-tab | blind floor reproduces **25/43** (58 %) of PoCGen's proto successes; **5/19** (26 %) on cmd-inj | `eval/pocgen_crosstab_differential.json` | `scripts/baselines/pocgen_crosstab_differential.py` |
| `tab:pocgendiff` | 57 trigger vuln / 50 usable fix / **31** genuine / **17** pollute the fix / 2 replay error | `eval/pocgen_replay_differential.json` (`fixed_oracle`) | `scripts/tables/build_paper_tables.py tab:pocgendiff` *(generated)*; `summary_differential` in the same file splits the 17 into 16 direct-assign and 1 (`deepref`) whose fixed version still pollutes, and names the 2 without a verdict (`connie`, `set-object-value`) |
| §app-measurements oracle-normalized rate | 15/23 (65 %) on the genuine differentials. The replay is joined to the cross-tab by advisory; a join on the package name alone gave 13/21, because `lodash` and `defaults-deep` each have two replayed subjects and the later one overwrote the one the advisory refers to | `eval/pocgen_crosstab_differential.json` → `oracle_normalized_rate` | same |
| `tab:xeco` (generated); published paper §PyPI | six PyPI advisories, both arms confirm all six: class pollution **5/5** in the paired run (`pydash`, `mesop`, `deepdiff`, `django-unicorn`, `onnx`) and path traversal **1/1** (`mako`), no discordant cell. The table of the earlier version showed only the three class-pollution subjects with disjoint mechanisms (`pydash`, `deepdiff`, `mesop`), 3/3. The earlier three-arm probe ran four of the five subjects and is printed for its alphabet sensitivity only (aware arm 3/4, fair arm 2/4) | `pypi/classpoll_paired.json` (5 subjects, all de-confounded), `pypi/pathtrav_deconf_mako_20260708.log`, `pypi/classpoll_3arm_20260707.log` | `scripts/tables/pypi_paired_report.py` prints all three runs; re-run with `deltapov/pypi_probe/run_classpoll_paired.py` |
| published paper §Scope, agentic orchestration | an LLM given the four phases as tools, on the 5 PyPI class-pollution advisories × 5 runs: **25/25** runs call the phases in the script's order and reach the script's verdict (one tool-call sequence across all runs). The model is gpt-oss-120b via Groq per commit `a5fee27` and the script docstring; the JSON does not record the provider. The earlier mock-agent run reached the same verdict on two subjects (2/2) | `extra_runs/agentic_vs_script_live_multi.json` (per-run tool-call sequence and verdict), `extra_runs/_r1_multi.log`; mock run `pypi/agentic_vs_script.json` | `scripts/tables/agentic_vs_script.py --live --k 5 --out results/extra_runs/agentic_vs_script_live_multi.json` (Docker and an API key); without `--live` it runs the mock agent |
| §results-c4 "the extractor ports to Python by changing only the guard idiom" | one predicate, three idiom tables: `js` (npm), `py` (per-case PLAN), `py-survey` (dataset-wide, a superset of `py`). The decision shape is shared; only the patterns differ | `deltapov/dte/guard_idiom.py` | `python -c "from deltapov.dte.guard_idiom import IDIOMS, is_security_guard as g; print(sorted(IDIOMS)); print(g('if (k === \"__proto__\") return'), g('if part.startswith(\"__\"):', idiom='py'))"` |
| §results-c4 guard-delta recovery | **91** of 111 advisories | `deltapov/pypi_probe/results/full_funnel_111.log` → `PLAN (Delta)` | `deltapov/pypi_probe/run_pipeline_funnel.py` |
| §results-c4 unbounded taxonomy | **0/21** usable: 2 sink-hardening, 15 non-invertible guard, 4 no guard | `pypi/injection_partition.tsv` (tally line at the foot) | hand-classified from the patches; read directly |
| §results-c4 path-traversal toolkit | 4 universal techniques; `../` covers 42 of 44 token-shaped cases | `pypi/dataset_summary.txt`, `pypi/census_regimes_20260708.txt` | `deltapov/pypi_probe/pypi_census_regimes.py` |

## Dataset, denominators, provenance

| Paper location | Number | Source | Regenerate |
|---|---|---|---|
| `tab:denom`, `fig:funnel` (materialized) | **110** by flow (73/28/9), **105** by folder (72/23/10) | `../dataset/npm/index.csv`: 110 rows with an `in_flow_census` column; folder = the 105 with a case directory, flow = the 109 flagged yes | `scripts/tables/build_report.py` derives both from the manifest *(generated)*; **see Known discrepancy 9** |
| `tab:denom` (bounded) | **82** by flow (73 PP + 9 path) and by folder (72 PP + 10 path) | `../dataset/npm/index.csv` | see reconciliation below |
| `tab:denom` (cmd-inj) | **28** materialized, **22** clean | `cmdinj_partition.tsv`, `../dataset/npm/index.csv` | see Known discrepancy 3 |
| `tab:denom` (analyzed) | **89** = 61 bounded + 28 cmd-inj | `eval/`, `ablation/`, `cmdinj_partition.tsv` | pooling rule at the top of this file |
| `tab:datachar` | median 2 files, +15/−2 lines, guard-add 56 % / guard+rewrite 34 % / rewrite 10 %, 100 distinct packages, median age 11.5 yr, median 8.0k weekly downloads | `eda/patch_stats.csv` (105 rows), `eda/package_meta.csv` (100 rows) | `scripts/tables/build_paper_tables.py tab:datachar` *(generated)*; **see Known discrepancy 10** |
| `tab:dataset` | per-class stored census 72 / 23 / 10 | `../dataset/npm/index.csv` | `scripts/tables/build_results_tables.py` *(generated)* |
| §eval Π-presence probe | static reachability on the npm subjects | `codeql_probe_log/filtered_full63.log` | **not regenerable here**; see Known discrepancy 5 |
| Provenance quarantine | 4 cases dropped for advisory/fix-commit repo mismatch | `provenance_audit.md`, `../dataset/npm/index.csv` `exclusion_reason` | `scripts/analysis/provenance_audit.py` regenerates the counts and the flag set; the hand triage is read directly |
| PyPI inclusion frame | 114 materialized | `../dataset/pypi/index.csv` (114 rows, `entry` + `included` + `in_funnel_census`), `../dataset/pypi/inclusion_criteria.md`, `../dataset/pypi/FLOW.md` | see Known discrepancy 4 |
| DTE inputs | 85 TaintSignatures | `corpus/<case>/taint_signature.json` | PLAN phase of `deltapov/orchestrator.py`, driven by `scripts/run_batch_dispatch.py` |

## Secondary, not headline

| File | What it is |
|---|---|
| `_variants/` | dev snapshots and the label-free ablation. **Read `_variants/README.md` before using anything here.** Several files are superseded floors kept for provenance, not current results. |
| `patch_completeness/` | patch-completeness probe (secondary, N=3); not cited as a headline number |
| `pilot_rerun_log/` | pilot re-run logs behind the Π re-measurement |
| `pypi/` | PyPI probe outputs and the console logs of the runs behind them. `classpoll_paired.json`, `dataset_summary.txt`, `injection_partition.tsv`, `census_regimes_20260708.txt` and the dated arm logs are cited above; the `*_run.log` files are their transcripts. `pipeline_funnel_37.txt` is the funnel at N=37, superseded by `deltapov/pypi_probe/results/full_funnel_111.log` |
| `eda/` | corpus characterization inputs. `patch_stats.csv` and `package_meta.csv` feed `tab:datachar`; `rule_worksheet.csv` is the 105-row worksheet the guard-rule classification was done on by hand, kept for audit and read by no number |
| `alphabet_cardinality.md`, `census_ac_membership.md`, `llm_variance.md`, `report.html` | regenerated on demand by the scripts above; not tracked, so a checkout contains only frozen evidence |
| `batch_full_census.html`, `census_ac_membership.md` | generated by the table/census scripts; regenerated on demand, not frozen evidence |

---

## Denominator reconciliation

The npm corpus is counted two ways and the paper reports both. `../dataset/npm/index.csv` now
carries both, one row per materialized advisory:

* **Flow census, 110 rows:** every advisory dispatched into analysis.
* **Folder census, 105 rows:** the subset stored here as a case folder
  (`advisory.json` + `patch.diff` + `oracle.json`). Split 72 PP / 23 cmd / 10 path.
* **The 5-row difference** is entirely command injection and is itemized in the
  `exclusion_reason` column: 4 provenance-quarantined (`diskstats`, `scp`,
  `samsung-remote`, `strider-git`/`im-metadata`; see `provenance_audit.md`) and 1
  pilot-only subject outside the census.
* **The 9-vs-10 path-traversal difference** is one entry, `GHSA-rwv8-jvff-jq28`
  (`public`): stored as a folder but never dispatched, so it counts in the folder route
  and not in the flow route. Its `exclusion_reason` says so.

Patch, guard and package statistics (`tab:datachar`) are computed on the 105 stored
entries because they need the stored diff; class and temporal proportions are reported on
the full 110.

---

## Known discrepancies

Numbers we cannot currently regenerate cleanly, or where two artifacts of this repository
disagree. Listed here, not left to be discovered.

**1. RESOLVED: the call-shape rule column and the dot-path ladder.** Kept only because
paper drafts before v5 print the superseded 32 and 1/7.

`eval/L_cs_rule.json` was once a one-row stub (`CVE-2021-23438`; discrepancy 14 explains
how). Regenerated with `scripts/ablation.py --layer L_cs_rule --eval`, it carries 52 rows,
49 eligible bounded, and agrees with the committed per-case verdicts on all 50 comparable
cases. The column is **26/61**: against the L0 floor the sweep recovers `node-simple-router`
and regresses on seven prototype-pollution cases (`undefsafe`, `@strikeentco/set`,
`confinit`, `nodee-utils`, `pathval`, `doc-path`, `just-safe-set`, all
`witness_oracle_mismatch`), so 32 − 7 + 1 = 26. `tab:callshape` generates **2/7 → 2/7 →
2/7**; the floor confirms two because its recorded per-package invocation already carries
both writer shapes (`scripts/config/eval_config.py`, `dotpath_arg_order`).

**2. The A_C-membership count.** `scripts/analysis/census_ac_membership.py` classifies the 82
bounded advisories as 51 `IN_A_C`, 31 `AMBIGUOUS` (a structural guard naming no
enumerable token) and **0 `OUT_A_C`**. The key claim is the zero: no patch in the
corpus blocks a dangerous key outside the pre-specified alphabet, under both the
mechanical rule and the per-case hand audit in the generated appendix. A count of "76
guard-deltas inside `A_C`" does not correspond to any cell this census produces and
should not be read off this file.

**3. The command-injection denominators.** `cmdinj_partition.tsv` carries 24 live rows
(A=13, B=11). The paper's clean subset of 22 removes `hot-formula-parser` (a CWE-94
mislabel) and `im-metadata` (pilot-only), giving A=12 / B=10; the full set of 28 adds the
4 provenance-quarantined cases, giving A=16 / B=12. The quarantined rows carry a `member`
column so both columns of `tab:cmdinj` and all 28 rows of `tab:appcmd` are generated from
this one file. The mode assignment is a human reading of each patch (sink rewrite versus
added value-guard), not a tool output; `C = 0` is unchanged with or without the caveated
cases.

**4. The PyPI corpus is counted two ways, and they differ by five cases.**
`../dataset/pypi/index.csv` now records both, per row:

* `included`: meets the stated inclusion frame, **108** (5 class pollution / 50 path
  traversal / 31 code / 22 command injection).
* `in_funnel_census`: present in `deltapov/pypi_probe/results/full_funnel_111.log`, **111**
  (5 / 53 / 30 / 23), which is the split the paper reports.

The five disagreeing cases are named in the CSV. Four (`CVE-2009-2659` django,
`CVE-2014-3225` cobbler, `CVE-2015-1195` glance, `CVE-2021-21386` apkleaks) are in the
funnel census but have **no stable pre-fix version below the patched one**, so they fail
the frame's own installability criterion; one (`GHSA-46h3-79wf-xr6c` picklescan) meets the
frame but is absent from the funnel run. `108 − 1 + 4 = 111`. The bounded transfer result
does not depend on which census is used (all five are path/code/command cases and none is
one of the class-pollution or path-traversal subjects driven end to end), but the
`111`-based counts, including the 91 guard-delta recoveries, are computed over the funnel
census.

**5. The static reachability probe is a recorded log, not a re-runnable step.**
`codeql_probe_log/filtered_full63.log` reports `entries: 63 (filtered to patched file)`
and ends with `FILTERED: flow(Π≠∅)=50/62  Π=0=12/62`. The CodeQL queries and driver are
not shipped and the CodeQL version is not recorded, so this measurement is auditable from
the log only. The paper now reports these figures directly (63 probed, 62 returned, 50 with a flow).
What remains open is only that the probe cannot be re-executed from this repository.

**6. Three census rows are dispatched but never analysed.** `eval/L0.json` has 52 rows, of
which three (`@aws-sdk/shared-ini-file-loader`, `js-data`, `public`) carry `cls: "?"` and
`reason: "no taint_signature.json ..."`. No TaintSignature was produced, so they reach no
verdict and fall outside the analysed denominator, which is why the census is 49 and not
52. Counting successes over all 52 rows gives a different rate than the paper reports.
All three now carry an `exclusion_reason` in `../dataset/npm/index.csv` saying so.

**7. Result-table scripts write into this tree.** `scripts/tables/build_batch_breakdown.py`
writes `batch_full_census.html` and `scripts/analysis/census_ac_membership.py` writes
`census_ac_membership.md` here. Both are regenerated output, not frozen evidence.

**8. The sampling frame is an external count.** The funnel's top stage, 141 advisories
(94 prototype pollution / 36 command injection / 11 path traversal), is a census of the
SecBench.js entries for the three target CWE classes. It is a property of that public
benchmark, not of this repository, so it is carried as a documented constant in
`scripts/tables/build_report.py` and is recountable only against SecBench.js itself. Every stage
below it is derived from `../dataset/npm/index.csv`, so the funnel cannot drift from the
manifest. `../dataset/npm/selection_141.csv` itemizes the frame case by case: one row per
SecBench.js advisory with the set it ends up in (`analysed_set` 61, `held_out_set` 21,
`command_injection_set` 22, `set_aside` 6) or, for the 31 `not_kept`, the reason: the fix
commit changes no JavaScript file (12), the fix commit cannot be retrieved (7: repository
gone 3, link not a commit 2, fetch failed at run time 2, see `corpus/<case>/error.json`),
the CVE identifier is shared with a kept advisory (9), or the case reached no verdict (3:
no constraint signature 2, never run 1). The file is built in the development repository
from the per-case results; the 4 provenance-quarantined advisories are also documented in
`provenance_audit.md` and in the manifest's `exclusion_reason` column.

**9. One command-injection subject is counted twice in one artifact and once in the
other.** `results/cmdinj_partition.tsv` carries 28 rows, treating `CVE-2019-10788`
(advisory package `strider-git`) and `im-metadata` as two subjects: the first quarantined
on a provenance mismatch, the second a pilot-only subject outside the census.
`dataset/npm/index.csv` carries one row for both, keyed `CVE-2019-10788` with package
`im-metadata`; the relabelling the pipeline itself applies, asserted by
`tests/test_config_loader.py` (`strider-git mislabel fixed`) and relied on by
`load_config()`, which must return exactly the 28 pilot entries.

The consequence is that the flow census derived from the manifest totals **109**
(73 / 27 / 9) where the paper reports **110** (73 / 28 / 9). This is the unresolved
three-package collision `provenance_audit.md` flags (`diskstats`, `scp`, `strider-git`
and `im-metadata` share tangled advisory/fix-commit metadata), and it is a question about
what the subject *is*, not an arithmetic slip. We do not resolve it by editing the
manifest: relabelling that row to `strider-git` breaks the pipeline's own configuration
and its tests, while adding a second row makes the pilot set 29. The folder census
(105 = 72 / 23 / 10) is unaffected and matches the paper exactly, as does every result
denominator: the command-injection headline is the clean 22, and `C = 0` holds on 22,
24 and 28 alike.

**10. Two cosmetic figures differ from the regenerated tables.** Both are small and
neither touches a claim.

* `tab:datachar` reports a median of 9.7k weekly downloads. Recomputed over the 100
  distinct packages in `eda/package_meta.csv` (the basis the same row's ">1M: 31" and
  "<1k: 34" counts use, and those two reproduce exactly), the median is **8.0k**.
  Taken per advisory instead it is 10.2k, so neither basis yields 9.7k. The rewrite
  share likewise rounds to 10 % (10 of 105), not 9 %.
* `tab:twoaxis` labels its bounded row "32 confirmed by the blind floor / 29 miss".
  Those are the *patch-aware* floor's numbers; the blind floor is 33 confirmed and 28
  missed. The generated table uses the blind floor consistently.

**11. `tab:variance` is not reconstructible from the shipped logs.** The table reports
that across 46 cases run at least twice through LLM concretization the payload differs on
41 and the verdict flips on 18. The shipped `history.jsonl` files record only
`backend: "pbt"` runs (the Z3$+$LLM fallback route's records are not among them), so
the 46-case population cannot be rebuilt here. `scripts/variance/llm_variance.py` runs and writes a regenerated `llm_variance.md`, but over a
different population (131 multi-run cases of any backend, 35 verdict-unstable), so its
output is not the table.

The claim the table serves does not rest on it: `tab:variance-ctrl` is a *controlled*
k-repeat with k=20 at fixed model and temperature, it reproduces exactly from
`variance/controlled_variance_groq_t07.json`, and the paper already presents it as the
rigorous version ("This is a cross-batch observation; Table variance-ctrl gives a
controlled k-repeat"). Read `tab:variance` as a descriptive
observation whose raw logs were not carried into the artifact.

**12. Seven per-case directories disagree with their own layer summary.** The summaries are
authoritative (pooling rule at the top of this file); the per-case directories are working
output a later run can overwrite. Run
`python -m scripts.analysis.check_percase_consistency`: it compares all 396 shipped
`<LAYER>/<CVE>_run0/verdict.json` files, prints the per-directory diagnosis, and shows how
each pooled column would read under either source. All seven are provably stale from their
own `spec.json`: a delta-blind run whose key domain omits `__proto__`, a
prototype-pollution case carrying a path-traversal property, a floor run handed the
`withInheritedProps.set` call-shape `eval_config.py` says it must not have, so every
column stands as the summary reports it. Only `L0_nodelta` is affected at all: its 33 would
read as 32. Seven further `L_dom_rule` directories were undetermined until the arm was
re-run; that settled them in the summary's favour and moved one other case, discrepancy 13.
No directory has been deleted.

**13. The deterministic domain-reflect arm lifts one case; the paper prints no lift.**
The re-run of `L_dom_rule` over the census reproduced the previous summary on 48 of 49
eligible bounded cases and changed exactly one: `mpath` (CVE-2021-23438), `no witness in
domain` before, `confirmed` now. It is deterministic: `scripts/ablation.py --layer
L_dom_rule --eval --cves CVE-2021-23438 --repeat 5` confirms 5 of 5. Pooled, the
domain-rule column is therefore **33/61** (PP 30, path 3), not the 32 `tab:ladder` prints.

`mpath` is the corpus's one blind-only win: its guard-delta narrows the key domain past a
canonical token, so `L0` misses it (`no_witness_in_domain`) while `L0_nodelta` confirms it.
The rule widening recovers exactly that case and lands on the delta-blind floor's own
number; the LLM domain arm does not (`witness_oracle_mismatch`) and stays at 32/61. So the
`tab:ladder` domain-rule column should read 30 / 3 / 33, and the sentence "widening the
input domain, by a deterministic rule or by an LLM ..., lifts no additional case" no longer
matches the evidence.

**14. Running an arm on a subset overwrites the whole summary.** `scripts/ablation.py`
ends with `out.write_text(json.dumps(rows))`, where `rows` holds only the cases of *this*
invocation. So `--layer X --eval --cves <one-cve>` silently replaces the 52-row
`results/eval/X.json` with a one-row file. This is almost certainly how the original
`eval/L_cs_rule.json` became a one-row stub: the row it contained was `CVE-2021-23438`,
the case a spot-check would naturally target. Anyone re-running a single case must copy the
summary aside first and restore it afterwards, as was done for the `--repeat 5` check in
discrepancy 13. The guard this entry proposed now exists. `--cves` over a proper subset exits 2
and asks for `--out-root DIR`, which redirects every artifact a run writes while its inputs
are still read from `results/`; a full-set run writes the canonical path as before, so every
regenerate command in this index is unaffected. Two summaries were already left partial by
the old behaviour, and the guard does not undo those (discrepancy 16).

**15. `results/corpus/` is an input as well as a record.** Each case directory holds the
extracted `taint_signature.json` (or `NN_dte.json`), and 111 of them hold the pre/post source
trees under `_src/`. `scripts/ablation.py` and `scripts/run_batch_dispatch.py` read that
signature instead of re-deriving it, and `_read_sig_json` raises `FileNotFoundError` when it
is missing, so deleting one case directory stops `reproduce_case.py` on that case.

The signature can be re-derived in principle: `run_one` without a `signature=` argument calls
`_extract_signature_via_joern`. Three things prevent it here. Joern ships only inside the dev
container (`docker build -t deltapov:dev .`); the materialiser builds the pre/post trees from
the dataset folder, where a case carries only `advisory.json`, `patch.diff` and `oracle.json`,
so the trees come from `_src/` or not at all, and 3 of the 75 cases behind the pooled floor
have neither; and no shipped script drives the PLAN phase over the corpus. So a re-run starts
from the recorded DTE inputs, which is what was checked: both deterministic floors re-run over
pilot and census reproduced every verdict.

**16. Four arm summaries are partial.** `eval/L_route.json` and `eval/L_route_llm.json` hold
18 rows each where a full `--eval` run writes 52, and `ablation/L_repair.json` and
`ablation/L_repair_blind.json` hold 3 where a full pilot run writes 28. That is discrepancy 14
happening four times: a `--cves` subset run replaced the summary and the residue is what ships.
No number reads the routed pair. The repair pair is cited by §results-c3 pilot LLM
concretization, whose 4/11 the 3-row file cannot show; that row now says to regenerate, and a
full run prints exactly `command-injection: success 4/11`.

A full re-run was checked against both. On the 18 shared cases `L_route_llm` agrees exactly;
`L_route` disagrees on `CVE-2021-23438` (`mpath`), where the shipped row records
`witness_oracle_mismatch` and a current run confirms. `mpath` is the case a spot-check
naturally targets, and the shipped rows predate the call-shape corrections now in
`scripts/config/eval_config.py`, so spot-check residue fits what is here. We keep the
recorded files rather than overwrite them with today's run: they are the paper-era record and
no claim depends on them.

**17. The full rerun of the LLM constraint experiment has no result files here.** The experiment
on 20 prototype-pollution advisories was run three times. The first run (7 of 20) is in
`ablation_hyp_run_7of20/`. The reported run (4 of 20) is in `ablation_hyp/`. The third, a full
rerun that gave 8 of 20, is known only from the note in the `tab:hyparm` row above. All three
counts are below the 12 of the patch constraint.

**18. Two numbers of the comparison with other tools have no per-advisory file here.** They are
the 7 of 22 command-injection advisories that NodeMedic-FINE confirms and the 8 of 9
path-traversal advisories that PoCGen confirms. `pocgen_headtohead.json` covers PoCGen on
prototype pollution and command injection only, although the NodeMedic-FINE row in section C2
names it as a source.
