# TN1 held-out pre-registration
- Frozen at development-repo commits 58e8798e (tree) / 18aa9d03 (eval_config.py).
  Those hashes belong to the private development repository and cannot be resolved in
  this artifact, so the freeze is pinned here by content instead. What the freeze is
  about is the held-out case list, so that is what is pinned:

    sha256(canonical A1_BOUNDARY) = 2e8db3714e67ff255ded8989de113e76f9ddf4bde3454b9f8fc46f3860cb0668
    21 cases, all prototype pollution

  Recompute it from the repository root, no git required:

    python -c "import json,hashlib; from scripts.config.eval_config import A1_BOUNDARY; \
      print(hashlib.sha256(json.dumps(A1_BOUNDARY,sort_keys=True,separators=(',',':')).encode()).hexdigest())"

  Earlier revisions of this file pinned two whole source files instead:
  `sha256(eval_config.py) = b234e84d...` and `sha256(ablation.py) = 4d4724c2...`. Neither
  matches what ships, and the mismatch is not evidence of a changed freeze. Both files
  were reorganised after it: they moved under `scripts/config/` and `scripts/`, their
  imports and path handling changed, `ablation.py` gained an `--out-root` option and the
  guard that refuses a subset run rather than overwriting a summary (Known discrepancy 14),
  and dated comments came out. None of that reaches the held-out set or the layer
  definitions -- the `A1_BOUNDARY` mapping is byte-identical to the artifact's first
  commit apart from one comment losing a date. A whole-file hash is the wrong pin for a
  file that is expected to be refactored; the mapping hash above is not, which is why it
  replaces them.

  The held-out case list is `A1_BOUNDARY` in scripts/config/eval_config.py, and the run is
  reproduced with `python -m scripts.ablation --set a1_boundary --layer L0`
  (resp. `--layer L0_nodelta`).
- Holdout set = A1_BOUNDARY (21 bounded cases, held out of the C1 floor of 61)
- Alphabet + rule grid + prompt FROZEN before this run (not tuned on holdout)
- Run date: 2026-07-14
- Decision rule (pre-registered): expect L0 == L0_nodelta case-for-case (0 patch-only win).
  Any (L0=success, L0_nodelta=fail) case = a real (B=0,P=1) falsifier -> report honestly.

## Outcome (recorded after the run)

- 21 held-out bounded advisories, all prototype pollution.
- Patch-aware floor L0: 0 confirmed. Delta-blind floor L0_nodelta: 3 confirmed.
- Patch-only wins (the pre-registered falsifier, L0 success & L0_nodelta fail): **0**.
- Blind-only: 3 (eivindfjeldstad-dot, lodash CVE-2018-16487, nested-property).
- Per-case verdicts: `L0.json`, `L0_nodelta.json`; raw records: `history.jsonl`;
  run transcript: `tn1_run.log`.
