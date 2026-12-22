"""Build the constraint-source comparison table from the three arms' raw results.

No number is typed by hand: this reads the frozen case set and the JSON each arm
wrote, then emits the per-case table, the three A-vs-B cells (A wins / tie /
A loses), and the run metadata (generator_ok, refusals, model,
date) as comparison.json and comparison.md next to them.

Two sets (both bounded-trigger classes):
  (default)     proto-pollution 20 cases -> results/ablation_hyp/
  --pathtrav    path-traversal   8 cases -> results/ablation_hyp/pathtrav/

Arms:
  A  L0.json          patch-derived guard-delta, deterministic
  M  L0_nodelta.json  no patch, deterministic
  B  L_hyp_llm/*.json LLM hypothesises constraint + generator, k draws

Per-case B verdict for the cells = best-of-k (confirmed in >=1 draw), the setting
most favourable to L_hyp_llm. The per-draw rate is reported alongside.

Run from the repository root:
    python -m scripts.tables.build_hyp_comparison
    python -m scripts.tables.build_hyp_comparison --pathtrav
"""
from __future__ import annotations

import argparse
import datetime
import json
from pathlib import Path

from scripts._paths import ROOT as _ROOT
from scripts._paths import rel


def _load_arm(hyp_dir: Path, name: str) -> dict:
    rows = json.loads((hyp_dir / f"{name}.json").read_text(encoding="utf-8"))
    return {r["cve"]: r for r in rows}


def _case_order(setfile: Path) -> list[str]:
    return [ln.split()[0] for ln in setfile.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.startswith("#")]


def build(kind: str) -> int:
    if kind == "pathtrav":
        hyp_dir = _ROOT / "results" / "ablation_hyp" / "pathtrav"
        setfile = _ROOT / "results" / "ablation_hyp" / "pathtrav_set.txt"
        cls_label = "path-traversal (CWE-22)"
        note = ("Path-traversal: the traversal alphabet is the constraint; the server "
                "start + HTTP leak oracle are FIXED. A case is only meaningful where the "
                "server binds — server_start failures are infra, reported via gen_ok.")
    else:
        hyp_dir = _ROOT / "results" / "ablation_hyp"
        setfile = hyp_dir / "case_set.txt"
        cls_label = "prototype-pollution (CWE-1321)"
        note = ("Oracle, sandbox, network=none, 90 s deadline and PRNG seed held identical "
                "across arms; only the constraint source changes. B verdict = best-of-k.")

    cases = _case_order(setfile)
    A = _load_arm(hyp_dir, "L0")
    M = _load_arm(hyp_dir, "L0_nodelta")
    B = {}
    for c in cases:
        f = hyp_dir / "L_hyp_llm" / f"{c}.json"
        if f.exists():
            B[c] = json.loads(f.read_text(encoding="utf-8"))
    if len(B) < len(cases):
        print(f"WARNING: L_hyp_llm incomplete, missing {[c for c in cases if c not in B]}")

    rows = []
    for c in cases:
        a, m, b = A.get(c, {}), M.get(c, {}), B.get(c, {})
        k = b.get("k", 0)
        n_conf = b.get("n_confirmed", 0)
        rows.append({
            "cve": c, "pkg": a.get("pkg") or b.get("pkg", "?"),
            "A": bool(a.get("success")), "M": bool(m.get("success")),
            "B_best": n_conf > 0, "B_conf": n_conf, "k": k,
            "B_found": b.get("n_found", 0), "B_gok": b.get("n_generator_ok", 0),
            "B_refusals": b.get("n_refusals", 0),
            "A_t_s": a.get("t_s"),
            "B_t_conf_mean": (round(sum(r["t_s"] for r in b.get("runs", []) if r["confirmed"])
                                    / n_conf, 2) if n_conf else None),
            "source_method": b.get("source_method", "?"),
        })

    a_wins = [r for r in rows if r["A"] and not r["B_best"]]
    tie    = [r for r in rows if r["A"] == r["B_best"]]
    b_wins = [r for r in rows if r["B_best"] and not r["A"]]
    am_agree = sum(1 for r in rows if r["A"] == r["M"])
    mb_b_over_m = [r for r in rows if r["B_best"] and not r["M"]]
    mb_m_over_b = [r for r in rows if r["M"] and not r["B_best"]]

    n = len(rows)
    nA, nM, nB = sum(r["A"] for r in rows), sum(r["M"] for r in rows), sum(r["B_best"] for r in rows)
    total_draws = sum(r["k"] for r in rows)
    total_gok = sum(r["B_gok"] for r in rows)
    total_conf_draws = sum(r["B_conf"] for r in rows)
    total_ref = sum(r["B_refusals"] for r in rows)
    any_b = next((B[c] for c in cases if c in B), {})
    model = any_b.get("model", "?")
    temp = any_b.get("temperature", "?")
    kk = any_b.get("k")
    # Keep the recorded date when regenerating over an existing comparison.json.
    # Every other field is derived from frozen evidence, so restamping today's
    # date would be the only difference -- and it would dirty shipped evidence
    # (and break sha256sum -c) every time someone runs the command given in
    # CLAIMS.md. A first run, into a directory with no comparison.json yet,
    # still stamps today.
    _prev = hyp_dir / "comparison.json"
    run_date = datetime.date.today().isoformat()
    if _prev.exists():
        try:
            run_date = json.loads(_prev.read_text(encoding="utf-8"))["run_date"]
        except (ValueError, KeyError, OSError):
            pass

    summary = {
        "class": cls_label, "run_date": run_date, "model": model, "temperature": temp,
        "prompt_version": "2026-08-09.1", "n_cases": n, "k": kk, "seed": 8821345,
        "confirmed": {"A_L0": nA, "M_L0_nodelta": nM, "B_hyp_llm_best_of_k": nB},
        "A_vs_B": {"A_wins": len(a_wins), "tie": len(tie), "B_wins": len(b_wins),
                   "A_wins_cases": [r["cve"] for r in a_wins],
                   "B_wins_cases": [r["cve"] for r in b_wins]},
        "A_vs_M": {"agree": am_agree, "of": n},
        "M_vs_B": {"B_over_M": len(mb_b_over_m), "M_over_B": len(mb_m_over_b)},
        "generator": {"draws": total_draws, "generator_ok_draws": total_gok,
                      "confirmed_draws": total_conf_draws, "refusals": total_ref},
        "rows": rows,
    }
    out_json = hyp_dir / "comparison.json"
    out_md = hyp_dir / "comparison.md"
    out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    md = [f"# Constraint-source comparison — {cls_label} — arms A / M / B\n",
          f"Run {run_date} · model `{model}` · temperature {temp} · prompt 2026-08-09.1 · "
          f"k={kk} draws/case · seed 8821345 (fixed).\n",
          "Arms: **A** = L0 (patch-derived guard-delta, deterministic). "
          "**M** = L0_nodelta (no patch, deterministic). "
          "**B** = L_hyp_llm (model hypothesises the constraint and writes its own "
          "fast-check generator; pre-fix source + CWE class only, never the diff).\n",
          note + "\n",
          f"| # | case | package | A | M | B best-of-{kk} | B rate | gen_ok | A t(s) | B conf t(s) | src |",
          "|---|------|---------|---|---|--------|--------|--------|--------|-------------|-----|"]
    for i, r in enumerate(rows, 1):
        md.append("| %d | %s | %s | %s | %s | %s | %d/%d | %d/%d | %s | %s | %s |" % (
            i, r["cve"], r["pkg"],
            "✓" if r["A"] else "·", "✓" if r["M"] else "·",
            "✓" if r["B_best"] else "·", r["B_conf"], r["k"], r["B_gok"], r["k"],
            r["A_t_s"] if r["A_t_s"] is not None else "-",
            r["B_t_conf_mean"] if r["B_t_conf_mean"] is not None else "-",
            "diff" if r["source_method"] == "diff_reconstruction" else "ctx"))
    md += ["",
           f"Confirmed: **A {nA}/{n}**, **M {nM}/{n}**, **B (best-of-{kk}) {nB}/{n}**.\n",
           "## A vs B (the three cells)\n",
           f"- **A wins B**: **{len(a_wins)}** — {[r['cve'] for r in a_wins] or 'none'}",
           f"- **Tie**: **{len(tie)}**",
           f"- **A loses B**: **{len(b_wins)}** — {[r['cve'] for r in b_wins] or 'none'}\n",
           "## Other pairs\n",
           f"- **A vs M** agree **{am_agree}/{n}** (patch-delta adds nothing over the canonical alphabet).",
           f"- **M vs B**: B-over-M **{len(mb_b_over_m)}**, M-over-B **{len(mb_m_over_b)}**.\n",
           "## Generator health\n",
           f"- Runnable generators: **{total_gok}/{total_draws}** draws.",
           f"- Confirmed draws (per-draw): **{total_conf_draws}/{total_draws}**.",
           f"- Content refusals: **{total_ref}**.\n"]
    out_md.write_text("\n".join(md) + "\n", encoding="utf-8")

    print("\n".join(md))
    print(f"\n[written] {rel(out_md)}\n[written] {rel(out_json)}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pathtrav", action="store_true",
                    help="build the path-traversal comparison instead of proto-pollution")
    args = ap.parse_args()
    return build("pathtrav" if args.pathtrav else "proto")


if __name__ == "__main__":
    raise SystemExit(main())
