#!/usr/bin/env python3
"""Orchestration ablation: does an LLM agent deciding the tool order change the verdict?

    python -m scripts.tables.agentic_vs_script            # mock agent, no API key
    python -m scripts.tables.agentic_vs_script --live     # real LLM agent
    python -m scripts.tables.agentic_vs_script --live --k 5 \
        --out results/extra_runs/agentic_vs_script_live_multi.json   # multi-run, held out of frozen

Drives the PyPI four-phase loop per case over the *same* tools and the *same*
authoritative oracle:

  script  -- a fixed-order driver: plan, implement, execute(vulnerable),
             execute(patched), reflect. Zero LLM.
  agent   -- an LLM that is given the four phases as callable tools and decides the
             sequence itself. ``--live`` uses the configured endpoint (needs a key);
             the default uses the deterministic stub driver, which exercises the same
             tool-calling loop without a network call.

If the two reach the same verdict, the orchestration layer is mechanical on this task,
which is what the paper claims. With ``--k`` the agent is repeated per case so the claim
is measured over several runs, not a single sample. Needs Docker (each phase runs the
subject in a container); no API key unless ``--live`` is passed. The provider is chosen
by _llm_config in the orchestrator (Groq -> Gemini -> OpenRouter); the paper's model is
gpt-oss-120b via Groq.

Writes results/pypi/agentic_vs_script.json by default; pass --out to keep the frozen file
untouched.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from scripts._paths import ROOT
from scripts._paths import rel
DRIVER = ROOT / "deltapov" / "pypi_probe" / "agentic_orchestrator.py"
OUT = ROOT / "results" / "pypi" / "agentic_vs_script.json"

# The five PyPI class-pollution subjects in the dataset (regime == class_pollution).
CASES = [
    ("CVE-2023-26145", "pydash"),
    ("CVE-2025-58367", "deepdiff"),
    ("CVE-2025-24370", "django-unicorn"),
    ("CVE-2025-30358", "mesop"),
    ("CVE-2026-34445", "onnx"),
]


def run(cve: str, mode: str, live: bool) -> dict:
    """One orchestration run; returns the sequence, the verdict, and the raw tail.

    Invokes the driver with PYTHONPATH=ROOT so it imports the deltapov package when run
    as a file path (the driver stopped being import-safe from a bare path in 600d738)."""
    cmd = [sys.executable, str(DRIVER), cve, "--mode", mode]
    if mode == "agent" and not live:
        cmd.append("--mock")
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                          env={**os.environ, "PYTHONPATH": str(ROOT)})
    out = proc.stdout

    seq, verdict = None, None
    for line in out.splitlines():
        if "tool-call sequence:" in line or "fixed sequence" in line:
            seq = line.split(":", 1)[1].strip()
        elif line.startswith("verdict:"):
            try:
                verdict = json.loads(line.split(":", 1)[1].strip())
            except json.JSONDecodeError:
                pass
    return {
        "mode": mode + ("" if live or mode == "script" else " (mock)"),
        "sequence": seq,
        "verdict": verdict,
        "exit_code": proc.returncode,
        "stdout_tail": out.strip().splitlines()[-6:],
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", action="store_true", help="use a real LLM (needs an API key)")
    ap.add_argument("--k", type=int, default=1, help="agent repeats per case (default 1)")
    ap.add_argument("--cves", default="", help="comma list of CVE ids (default: all five class-pollution)")
    ap.add_argument("--out", default="", help="output path (default results/pypi/agentic_vs_script.json)")
    args = ap.parse_args()
    live = args.live
    out_path = Path(args.out) if args.out else OUT
    cases = ([(c.strip(), "") for c in args.cves.split(",") if c.strip()]
             if args.cves else CASES)

    rows = []
    for cve, pkg in cases:
        print(f"=== {cve} ({pkg}) ===")
        script = run(cve, "script", live)
        agent_runs = [run(cve, "agent", live) for _ in range(max(1, args.k))]
        # identical when the agent verdict matches the script verdict (per run)
        def ident(a):
            return script["verdict"] is not None and script["verdict"] == a["verdict"]
        idents = [ident(a) for a in agent_runs]
        seqs = {a["sequence"] for a in agent_runs if a["sequence"]}
        print(f"  script : {script['verdict']}")
        for i, a in enumerate(agent_runs):
            print(f"  agent r{i}: {a['verdict']}  identical={idents[i]}")
        rows.append({"cve": cve, "package": pkg, "script": script,
                     "agent_runs": agent_runs,
                     "k": len(agent_runs),
                     "identical_runs": sum(1 for x in idents if x),
                     "identical_all": all(idents),
                     "distinct_sequences": sorted(seqs)})

    total_runs = sum(r["k"] for r in rows)
    total_ident = sum(r["identical_runs"] for r in rows)
    summary = {
        "live_llm": live,
        "n_cases": len(rows),
        "k": args.k,
        "total_agent_runs": total_runs,
        "identical_runs": total_ident,
        "cases_identical_all_k": sum(1 for r in rows if r["identical_all"]),
        "note": ("Per case the agent is run k times. 'identical' means the agent's "
                 "differential verdict equals the script's on that run. If the agent "
                 "always matches the script, the orchestration layer is mechanical on "
                 "these subjects; this exercises tool sequencing, not a repair agent."),
        "cases": rows,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"\nidentical verdict on {total_ident}/{total_runs} agent runs "
          f"({summary['cases_identical_all_k']}/{len(rows)} cases identical on all k)")
    print(f"[written] {rel(out_path)}")
    return 0 if total_ident == total_runs else 1


if __name__ == "__main__":
    raise SystemExit(main())
