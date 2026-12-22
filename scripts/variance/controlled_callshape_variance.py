"""Controlled k-repeat of the bounded CALL-SHAPE LLM arm.

The "LLM adds at most two bounded cases" claim is
stated from a single sample. The controlled k-repeat that exists
(``controlled_variance.py``) resamples only the command-injection *concretizer* path,
not the bounded call-shape arm that decides that claim. This harness fills that gap: it re-runs
the L_cs_llm call-shape arm end to end k times on the case(s) where the LLM arm differs
from the deterministic rule arm, under the authoritative oracle, and reports a per-case
success probability with a Wilson 95% CI.

Note on what varies. The call-shape proposer runs at temperature 0 (see
``run_batch_dispatch._reflect_caller``), so the LLM *proposal* is near-deterministic;
the variance this measures is therefore END-TO-END verdict stability (the sandbox oracle
re-executing under ``network=none``), which is exactly the flakiness the paper attributes
to the one genuine call-shape lift (``crud-file-server``, "a controlled repeat could
return it to zero"). Deleting the proposal cache each iteration (``--fresh``) forces the
proposer to re-run too, so any sampler contribution is included rather than replayed.

The other discordant bounded case, CVE-2019-10795, is a non-monotonic baseline artifact
(L0 confirms it, the deterministic call-shape sweep regresses on it, the LLM merely
restores it) and lives in the eval harness, not this CONFIG; it is handled analytically
in the paper, not by this repeat.

Run from ``deltapov/`` with Docker up and GROQ_API_KEY set:
    PYTHONPATH=$(pwd) python -m scripts.variance.controlled_callshape_variance --k 20 --fresh
"""
from __future__ import annotations

import argparse
import json
import os
from collections import defaultdict
from pathlib import Path

from scripts.run_batch_dispatch import CONFIG, _reflect_caller
from scripts.ablation import ABL, run_callshape_layer, load_sig
from scripts.variance.controlled_variance import wilson_ci
from deltapov.observability.recorder import RunRecorder
from scripts._paths import ROOT
from scripts._paths import rel

# Output root is overridable so a held-out re-run does not clobber the
# frozen results/variance/ evidence.
OUT = ROOT / os.environ.get("CALLSHAPE_VAR_OUT", "results/variance")

# The one genuine bounded call-shape LLM lift (path traversal, http-server call-shape).
# CVE-2019-10795 is deliberately excluded (baseline artifact, eval harness, see docstring).
DEFAULT_CASES = ["CVE-2018-3733"]

LAYER = "L_cs_llm"


def _callshape_cache(cve_id: str) -> Path:
    # Matches run_callshape_layer's cache path (neutral prompt, no model tag).
    return ABL / f"{LAYER}_callshape_{cve_id}.json"


def one_run(cve_id: str, cfg: dict, llm, i: int, fresh: bool) -> bool:
    if fresh:
        c = _callshape_cache(cve_id)
        if c.exists():
            c.unlink()
    rec = RunRecorder(cve_id=cve_id,
                      artifacts_dir=OUT / "callshape_runs" / f"{cve_id}_r{i}",
                      history_path=OUT / "callshape_history.jsonl")
    sig = load_sig(cve_id, cfg)
    v = run_callshape_layer(cve_id, cfg, sig, LAYER, rec, llm)
    return bool(v.success)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--k", type=int, default=20, help="repeats per case")
    ap.add_argument("--cves", default="", help="comma list (default: CVE-2018-3733)")
    ap.add_argument("--fresh", action="store_true",
                    help="delete the proposal cache each iteration (force re-sampling)")
    args = ap.parse_args()

    OUT.mkdir(parents=True, exist_ok=True)
    cves = ([c.strip() for c in args.cves.split(",") if c.strip()] if args.cves
            else DEFAULT_CASES)
    llm = _reflect_caller()

    os.environ.setdefault("DELTAPOV_BATCH_ID", "controlled-callshape-variance")
    verdicts: dict[str, list[bool]] = defaultdict(list)
    # Held-out cases (A1_BOUNDARY) are not in the pilot CONFIG; fall back to it so a
    # discordant held-out case can be k-repeated.
    from scripts.config.eval_config import A1_BOUNDARY
    for cve_id in cves:
        cfg = CONFIG.get(cve_id) or A1_BOUNDARY[cve_id]
        for i in range(args.k):
            try:
                ok = one_run(cve_id, cfg, llm, i, args.fresh)
            except Exception as exc:
                print(f"[{cve_id} r{i}] ERR {str(exc)[:100]}")
                ok = False
            verdicts[cve_id].append(ok)
            print(f"[{cve_id} r{i}] success={ok}", flush=True)

    hdr = "%-18s %-4s %-18s %-12s %s" % ("CVE", "k", "success p (95% CI)", "verdict-flip", "seq")
    print("\n" + hdr)
    print("-" * len(hdr))
    rows, n_flip = [], 0
    for cve_id in cves:
        seq = verdicts[cve_id]
        s, n = sum(seq), len(seq)
        lo, hi = wilson_ci(s, n)
        flip = (True in seq) and (False in seq)
        n_flip += flip
        seqstr = "".join("T" if x else "F" for x in seq)
        rows.append({"cve": cve_id, "k": n, "successes": s,
                     "p_hat": round(s / n, 3) if n else None,
                     "ci95": [round(lo, 3), round(hi, 3)], "flip": flip, "seq": seqstr})
        print("%-18s %-4d %-18s %-12s %s" % (
            cve_id, n, f"{s/n:.2f} [{lo:.2f},{hi:.2f}]" if n else "-",
            "YES" if flip else "no", seqstr))

    summ = {"layer": LAYER, "k": args.k, "temperature": 0, "fresh_cache": args.fresh,
            "n_cases": len(cves), "verdict_flip_cases": n_flip, "rows": rows}
    outp = OUT / "controlled_callshape_variance.json"
    outp.write_text(json.dumps(summ, indent=2), encoding="utf-8")
    print(f"\nverdict-flip {n_flip}/{len(cves)} cases  (k={args.k}, {LAYER}, temp=0)")
    print(f"[written] {rel(outp)}")


if __name__ == "__main__":
    main()
