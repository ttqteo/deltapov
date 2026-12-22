"""LLM payload-concretization variance, mined from existing run logs (quota-free).

Holding the *case* fixed, the Z3+LLM pipeline
produces a different payload on nearly every run and an UNSTABLE verdict (success
flips run-to-run). Contrast: the seed-pinned PBT generator is byte-identical across
runs (check with L0 --repeat). So a reported success rate that routes
through an LLM measures the sampler, not the method.

Reads results/corpus/history.jsonl (rows with a non-empty pov_code = the Z3+LLM
concretization path). Caveat: these are runs across batches, not a single controlled
k-seed sweep (quota-blocked); we report it as corroborating sampler-variance evidence.

    PYTHONPATH=$(pwd) python3 scripts/variance/llm_variance.py
"""
import collections
import json
from pathlib import Path

from scripts._paths import ROOT
from scripts._paths import rel
HIST = ROOT / "results" / "corpus" / "history.jsonl"
OUT = ROOT / "results" / "llm_variance.md"


def main() -> None:
    runs = collections.defaultdict(list)
    for ln in HIST.read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        r = json.loads(ln)
        pov = (r.get("pov_code") or "").strip()
        if pov:
            cid = (r.get("cve_id") or "").replace("abl_", "")
            runs[cid].append({"pov": pov, "success": bool(r.get("success"))})

    multi = {k: v for k, v in runs.items() if len(v) >= 2}
    rows, n_unstable, n_distinct_all = [], 0, 0
    for cid, v in sorted(multi.items()):
        n = len(v)
        distinct = len({x["pov"] for x in v})
        seq = [x["success"] for x in v]
        unstable = (True in seq) and (False in seq)
        n_unstable += unstable
        n_distinct_all += (distinct == n)
        rows.append((cid, n, distinct, sum(seq), unstable, seq))

    total = len(multi)
    lines = [
        "# LLM payload-concretization variance (mined from run logs, quota-free)",
        "",
        f"- Cases with >=2 LLM-concretization runs: **{total}**",
        f"- Cases whose payload is distinct on every run: **{n_distinct_all}/{total}** "
        f"({n_distinct_all/total:.0%})",
        f"- Cases with an **unstable verdict** (success flips run-to-run): "
        f"**{n_unstable}/{total}** ({n_unstable/total:.0%})",
        "",
        "Contrast: the seed-pinned PBT floor (L0) is byte-identical across runs "
        "(determinism litmus, `ablation.py --repeat`). The LLM path is not.",
        "",
        "| case | runs | distinct payloads | successes | verdict unstable? | sequence |",
        "|---|---:|---:|---:|:--:|---|",
    ]
    for cid, n, distinct, succ, unstable, seq in rows:
        s = "".join("T" if x else "F" for x in seq)
        lines.append(f"| {cid} | {n} | {distinct} | {succ} | "
                     f"{'YES' if unstable else 'no'} | {s} |")
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[llm_variance] {total} multi-run cases; "
          f"{n_unstable} verdict-unstable; {n_distinct_all} all-distinct-payload")
    print(f"[llm_variance] wrote {rel(OUT)}")


if __name__ == "__main__":
    main()
