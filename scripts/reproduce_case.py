"""One-command reproduction of a single pilot case.

    make reproduce CASE=CVE-2019-10744          # from the repository root
    PYTHONPATH=$(pwd) python3 scripts/reproduce_case.py CVE-2019-10744

Builds the per-package sandbox image, re-runs the deterministic L0 floor (no LLM,
seed-pinned) for the case, assembles a self-contained artifact bundle under
results/reproduce/<CASE>/, and asserts the verdict matches the recorded L0 result.
Exit 0 = reproduced; exit 1 = mismatch / inconclusive.
"""
import json
import shutil
import sys
from pathlib import Path

import scripts.ablation as ablation
from scripts.run_batch_dispatch import CONFIG as _PILOT_CONFIG
from scripts.ablation import run_case
from deltapov.validator.sandbox_image import build_sandbox_image

# Any case the paper reports a verdict for should be reproducible by name, so we
# merge the pilot dispatch config with the census and held-out configs rather than
# offering only the 28 pilot subjects.
CONFIG = dict(_PILOT_CONFIG)
try:
    from scripts.config.eval_config import EVAL_CONFIG, A1_BOUNDARY
    CONFIG.update(EVAL_CONFIG)
    CONFIG.update(A1_BOUNDARY)
except ImportError:  # eval_config is optional for a pilot-only checkout
    pass

from scripts._paths import ROOT as _ROOT
_DATASET = _ROOT / "dataset" / "npm"
_OUT = _ROOT / "results" / "reproduce"


# Every batch that carries a recorded L0 verdict, in the order we prefer them:
# the census supersedes the pilot on the five advisories they share, and the
# held-out batch is disjoint from both.
_BASELINES = (
    ("census (results/eval/L0.json)", _ROOT / "results" / "eval" / "L0.json"),
    ("pilot (results/ablation/L0.json)", _ROOT / "results" / "ablation" / "L0.json"),
    ("held-out (results/holdout_a1/L0.json)", _ROOT / "results" / "holdout_a1" / "L0.json"),
)


def _expected(case: str):
    """Recorded L0 verdict for the case, and which batch it came from.

    Returns (success, source_label), or (None, None) when no batch recorded this
    case -- in which case the run is inconclusive, not a pass.
    """
    for label, f in _BASELINES:
        if not f.exists():
            continue
        for r in json.loads(f.read_text(encoding="utf-8")):
            if r["cve"] == case and r.get("cls") not in (None, "?"):
                return r.get("success"), label
    return None, None


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: reproduce_case.py <CASE>", file=sys.stderr)
        return 2
    case = sys.argv[1]
    if case not in CONFIG:
        print(f"unknown case {case}; known: {', '.join(sorted(CONFIG)[:5])}...", file=sys.stderr)
        return 2
    cfg = CONFIG[case]

    print(f"[reproduce] {case} ({cfg['pkg']}@{cfg['ver']}) — building sandbox image...")
    build_sandbox_image(cfg["pkg"], cfg["ver"])

    # Redirect the L0 run's recorder output (per-run artifacts + history.jsonl) INTO
    # the reproduce bundle, which is gitignored. A reproduce run then never rewrites
    # the frozen results/ablation/ evidence tree (which would be timing-only churn).
    bundle = _OUT / case
    bundle.mkdir(parents=True, exist_ok=True)
    ablation.ABL = bundle / "_run"

    print("[reproduce] running deterministic floor L0 (0 LLM, seed-pinned)...")
    row = run_case(case, cfg, "L0", 1, None)

    # assemble a self-contained bundle: advisory + fix-diff (inputs) + recorder artifacts.
    ds = _DATASET / case
    for f in ("advisory.json", "patch.diff", "oracle.json"):
        if (ds / f).exists():
            shutil.copy(ds / f, bundle / f)
    art = ablation.ABL / "L0" / f"{case}_run0"
    if art.exists():
        for f in art.iterdir():
            if f.is_file():
                shutil.copy(f, bundle / f.name)
    (bundle / "reproduce_result.json").write_text(json.dumps(row, indent=2), encoding="utf-8")

    exp, src = _expected(case)
    got = row.get("success")
    print(json.dumps(row, indent=2))
    print(f"[reproduce] bundle -> {bundle.relative_to(_ROOT)}")
    if exp is None:
        # No recorded verdict means we have nothing to check against. That is an
        # inconclusive run, not a reproduction -- exit non-zero so it can never be
        # mistaken for a pass in a scripted sweep.
        print(f"[reproduce] verdict={got} but NO recorded L0 baseline for {case} "
              f"-> INCONCLUSIVE (nothing to compare against)")
        return 2
    ok = (got == exp)
    print(f"[reproduce] verdict={got} expected={exp} (from {src}) "
          f"-> {'PASS' if ok else 'MISMATCH'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
