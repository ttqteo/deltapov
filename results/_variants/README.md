# Non-authoritative result variants

These files are development snapshots and secondary ablations kept for provenance.
They are NOT read by `scripts/tables/build_results_tables.py` and no paper table is built
from them. The authoritative floors live at `results/eval/L0.json` (patch-aware) and
`results/eval/L0_nodelta.json` (delta-blind); the pilot floor is `results/ablation/L0.json`.

## eval/

| File | What it is |
|------|------------|
| `L0_singlerun.json` | Early single-run snapshot of the eval floor, taken before the Wave-2 census expansion. Superseded by `results/eval/L0.json`. |
| `L0_census48.json` | The 48-row census sweep the pooled-61 floor was computed from, kept because `results/eval/L0.json` was later overwritten by a single-case run. `scripts/analysis/select_hyp_case_set.py` reads it to redraw the frozen 20-case set, and doing so reproduces `ablation_hyp/case_set.txt` exactly. |
| `L0_repeat2.json` | Determinism check: the eval floor re-run with `--repeat 2`. Confirms the seed-pinned PBT floor is byte-stable across runs. |
| `L0_wave2_5.json` | Snapshot of the 5 cases added in the Wave-2 census expansion, before they were merged into the full eval set. |
| `L0_fresh_advisory.json` | Re-run of the floor on freshly re-materialized advisories, used to check that re-fetching source did not change verdicts. |
| `L0_labelfree.json`, `L0_nodelta_labelfree.json` | Label-free routing ablation (paper §threats): the per-class generator is routed from patch-code inference instead of the advisory CWE label. Secondary advisory-leakage threat check, not a headline number. |
| `_wave2_*.log`, `_wave2_expandB_summary.json` | Wave-2 census expansion run logs (materialize / verify / lodash config-fix). |
| `*_run.log`, `*_census.log` | Raw run logs for the fresh and label-free re-runs above. |

## ablation/

| File | What it is |
|------|------------|
| `L0_labelfree.json`, `L0_nodelta_labelfree.json` | Label-free routing ablation on the 28-case pilot set. |
| `*_run.log` | Raw run logs for the pilot fresh / label-free re-runs. |
