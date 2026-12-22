# scripts/

Analysis and reproduction scripts for DeltaPoV. Run them from the repository root with
`PYTHONPATH=.` set: they import each other as `scripts.<subpackage>.<name>`, so the
repository root must be on the path. Paths are resolved through `scripts/_paths.py`,
which finds the repository root by walking up to `pyproject.toml` rather than by counting
parent directories, so a script keeps working wherever in the tree it lives.

## Entry points (top level)

- `reproduce_case.py`: reproduce one case end to end (`make reproduce CASE=<id>`).
- `ablation.py`: the controlled ablation layers (`--layer L0`, `L0_nodelta`,
  `L_cs_rule`, `L_cs_llm`, `L_repair`, ...). This is the core of the measurement study.
- `run_batch_dispatch.py`: end-to-end dispatch over the whole corpus.
- `gen_checksums.py`: regenerate `SHA256SUMS` over every tracked file.
- `extra_runs_nov/`: the runs of 21 November 2026, the corrected call repair and the call
  repair with two more models. It has its own README.

## `config/`: case facts and oracles the entry points import

- `eval_config.py`: main-eval case facts (package, version, call-shape).
- `callshape_oracle.py`: ground-truth call-shape oracle (prototype-pollution and
  command-injection localization).
- `infer_class.py`: patch-code class inference for the label-free routing threat.
- `guard_spec.json`, `pilot_set.txt`: data read by the scripts above.

## `tables/`: generators that emit the paper tables from the committed result JSONs

- `build_paper_tables.py`: the paper tables no other generator covers (ladder, outcome
  cells, held-out, denominators, corpus characterization, command-injection outcomes,
  PoCGen re-score, cross-ecosystem, two-axis).
- `build_results_tables.py`, `build_batch_breakdown.py`, `build_report.py`,
  `build_dte_table.py`, `build_hyp_comparison.py`
- `labelfree_report.py`, `pypi_paired_report.py`, `agentic_vs_script.py`
- `loc_oracle_report.py`, `loc_oracle_cmdinj_report.py`

## `baselines/`: baselines and blind controls

- `blind_cmdinj_baseline.py`: pre-registered patch-free, LLM-free command-injection control.
- `loc_oracle_cmdinj.py`: localization-oracle command-injection experiment.
- `pocgen_replay_differential.py`, `pocgen_replay_oracle.py`,
  `pocgen_crosstab_differential.py`, `pocgen_headtohead.py`: re-score the PoCGen
  baseline under the authoritative oracle.

## `variance/`: variance and robustness controls

- `controlled_variance.py`, `controlled_callshape_variance.py`, `llm_variance.py`,
  `z3_sat_census.py`, `alphabet_count.py` (trigger-alphabet cardinality, tab:alphabet)

## `analysis/`: census, diagnostics and one-off analyses

- `check_paper_numbers.py`: recount the numbers of the paper from the recorded results.
- `census_ac_membership.py`, `check_percase_consistency.py`, `cluster_ni_bound.py`,
  `efficiency_measurement.py`, `predictor_confusion.py`, `provenance_audit.py`,
  `select_hyp_case_set.py`, `tag_batch.py`, `trace_case.py`,
  `verify_replace_case_study.py`
- `rerun_pi_pilot.py`, `rerun_pi_subset.py`, `run_gap_dispatch.py`

Each script's own module docstring has the details; this index only groups them.

The reproduction entry points that need no Docker and no API key are
`tables/build_results_tables.py`, `tables/build_batch_breakdown.py` and
`variance/alphabet_count.py`; they read the recorded evidence under `results/`. See
`results/CLAIMS.md` for which script produces which table.
