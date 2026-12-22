# Runs of 21 November 2026

Two sets of runs made after all other runs of the paper. Their records are in
`results/extra_runs_nov/`.

| Runs | Script | Development (61) | Held-out (21) |
|---|---|---|---|
| corrected deterministic call repair, `L_cs_rule_keep` | `call_repair_keep.py` | 34 | 0 |
| LLM call repair with Claude Opus 4.8 | `frontier_llm_run.py` | 35 | 1 |
| LLM call repair with DeepSeek V4.1 Flash | `frontier_llm_run.py` | 34 | 1 |

`call_repair_report.py` pools the recorded rows of the corrected repair and compares them with
the deterministic baseline. It needs neither Docker nor an API key:

```bash
python -m scripts.extra_runs_nov.call_repair_report
```

## Settings

- Seed 8821345, 90 s per Docker run, the authoritative oracle, the neutral prompt: the same as
  in the frozen runs.
- The corrected repair used 514 Docker runs: 374 on 49 development advisories and 140 on the 21
  held-out ones.
- DeepSeek V4.1 Flash ran at temperature 0. Opus 4.8 ran at the default of its API, which
  answered 400 to a `temperature` field.
- No request was refused by either model.

## Rebuilt images

An image cleanup on 19 November 2026 deleted the sandbox images of 12 development and 18
held-out advisories. We rebuilt them from the frozen configuration (`rebuild_dev.py`,
`rebuild_heldout.py`). The rebuilt images are not bit-identical, because transitive npm
dependencies and the `node:18-alpine` base are resolved again at build time.

- `rebuild_fidelity.py` compared the deterministic baseline on the original and on the rebuilt
  image for the 3 held-out advisories whose original image survived: same verdict and same
  reason, 3 of 3 (`_fidelity/fidelity.json`).
- The 12 development advisories gave the same pass or fail verdict as the recorded baseline, 12
  of 12 (`_dev_rebuild_check/`).

In `dev/L_cs_rule_keep.json` those 12 rows are marked `carried`: the summary was built before the
rebuild and takes their verdict from the baseline. The rerun in `_dev_rebuild_check/` confirms
all 12. The `404` errors in `pilot_holdout_run.log` and in `dev_pilot/` and `dev_census/` are the
missing images.

## How this code relates to the recorded runs

The runs were made in our development repository, which is not public. The `code_commit` field in
the result files names a commit of that repository. The scripts here are those scripts moved to
the import layout and environment-variable names of this artifact. The code of
`scripts/ablation.py`, used for the frozen runs, is unchanged; only its comments and help text
were edited. `call_repair_keep.py` adds its layer at run time.

After the move we checked the stopping rule with `tests/test_call_repair_keep.py`, and that
`call_repair_report.py` rebuilds both recorded summaries. We have not repeated the Docker and API
runs with the moved scripts.
