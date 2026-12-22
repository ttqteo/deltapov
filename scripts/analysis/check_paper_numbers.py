"""Recount the numbers of the paper from the recorded results.

    python -m scripts.analysis.check_paper_numbers

Reads recorded files only: no Docker, no LLM, no network. Each line shows the number printed in
the paper, the number counted here, and the files it was counted from. Exit code 1 if any differ.
"""
from __future__ import annotations

import json
import re
import sys

from scripts._paths import RESULTS

PP, PT = "proto-pollution", "path-traversal"
FAILED: list[str] = []


def load(path: str):
    data = json.loads((RESULTS / path).read_text(encoding="utf-8"))
    return data["rows"] if isinstance(data, dict) and "rows" in data else data


def bounded(path: str) -> dict:
    return {r["cve"]: r for r in load(path)
            if r.get("eligible") and r.get("cls") in (PP, PT)}


def pooled(layer: str) -> dict:
    """The 61 development advisories: pilot and census rows, the census row winning."""
    return {**bounded(f"ablation/{layer}.json"), **bounded(f"eval/{layer}.json")}


def ok(rows: dict, cls: str | None = None) -> set:
    return {c for c, r in rows.items() if r["success"] and cls in (None, r["cls"])}


def split(rows: dict) -> tuple:
    return len(ok(rows, PP)), len(ok(rows, PT)), len(ok(rows))


def check(section: str, what: str, paper, counted, source: str) -> None:
    good = paper == counted
    if not good:
        FAILED.append(what)
    print(f"{'ok  ' if good else 'DIFF'} {section:<5} {what}: paper {paper}, counted {counted}"
          f"  [{source}]")


def main() -> int:
    both = "ablation/ + eval/"
    l0, blind = pooled("L0"), pooled("L0_nodelta")
    base = ok(l0)
    reb = "extra_runs_nov/"

    check("5", "development set, baseline (proto, path, all)", (29, 3, 32), split(l0), f"{both}L0.json")
    check("5", "development set size", 61, len(l0), f"{both}L0.json")
    for what, layer, want in (("input repair, no LLM", "L_dom_rule", (30, 3, 33)),
                              ("input repair, LLM", "L_dom_llm", (29, 3, 32)),
                              ("call repair, no LLM, original", "L_cs_rule", (22, 4, 26)),
                              ("call repair, LLM", "L_cs_llm", (29, 5, 34))):
        check("5.1", what, want, split(pooled(layer)), f"{both}{layer}.json")
    keep = {r["cve"]: r for r in load(reb + "dev/L_cs_rule_keep.json")}
    check("5.1", "call repair, no LLM, corrected", (29, 5, 34), split(keep),
          reb + "dev/L_cs_rule_keep.json")
    check("5.1", "corrected repair: advisories lost", 0, len(base - ok(keep)), "same")
    rule, llm = ok(pooled("L_cs_rule")), ok(pooled("L_cs_llm"))
    check("5.1", "original repair keeps, loses, gains", (25, 7, 1),
          (len(base & rule), len(base - rule), len(rule - base)), f"{both}L_cs_rule.json")
    check("5.1", "LLM repair keeps, gains", (32, 2), (len(base & llm), len(llm - base)),
          f"{both}L_cs_llm.json")
    runs = sum(json.loads((RESULTS / reb / s / "L_cs_rule_keep.json").read_text(
        encoding="utf-8"))["summary"]["total_docker_runs"] for s in ("dev", "holdout"))
    check("5.1", "corrected repair, Docker runs", 514, runs, reb + "{dev,holdout}/L_cs_rule_keep.json")
    crud = load("variance/controlled_callshape_variance.json")[0]
    check("5.1", "crud-file-server, repeated runs", (19, 20), (crud["successes"], crud["k"]),
          "variance/controlled_callshape_variance.json")

    for cell in ("gptoss", "gptoss_exploit", "gemini", "gemini_exploit"):
        got = split(bounded(f"ablation/L_cs_llm_{cell}.json"))[:2]
        check("5.1", f"models and prompts, {cell}", (8, 5), got, f"ablation/L_cs_llm_{cell}.json")
    check("5.1", "models and prompts, no LLM", (8, 4), split(bounded("ablation/L_cs_rule.json"))[:2],
          "ablation/L_cs_rule.json")
    pilot = bounded("ablation/L0.json")
    check("5.1", "17 advisories, pilot defaults", (17, 11), (len(pilot), len(ok(pilot))),
          "ablation/L0.json")
    check("4", "17 advisories, development defaults", 9, len(base & set(pilot)), f"{both}L0.json")
    for tag, dev, held in (("opus48", 35, 1), ("deepseek41", 34, 1)):
        rows = [load(reb + f"{s}/L_cs_llm_{tag}.json") for s in ("dev", "holdout")]
        check("5.1", f"call repair, {tag} (development, held-out, refusals)", (dev, held, 0),
              (*(sum(bool(r["success"]) for r in x) for x in rows),
               sum(bool(r["refusal"]) for x in rows for r in x)),
              reb + f"{{dev,holdout}}/L_cs_llm_{tag}.json")

    for path, want in (("ablation_hyp", (12, 12, 4)), ("ablation_hyp/pathtrav", (3, 3, 4)),
                       ("ablation_hyp_run_7of20", (12, 12, 7))):
        c = json.loads((RESULTS / path / "comparison.json").read_text(encoding="utf-8"))["confirmed"]
        check("5.1", "constraint: patch, blind, LLM", want,
              (c["A_L0"], c["M_L0_nodelta"], c["B_hyp_llm_best_of_k"]), f"{path}/comparison.json")
    var = json.loads((RESULTS / "variance/controlled_variance_groq_t07.json").read_text(encoding="utf-8"))
    check("5.1", "input writing: advisories, verdict changes", (4, 3),
          (var["n_cases"], var["verdict_flip_cases"]), "variance/controlled_variance_groq_t07.json")
    check("5.1", "five seeds: verdicts that differ from one seed", 0,
          len(ok(bounded("ablation/L0_reseed.json")) ^ ok(pilot)), "ablation/L0_reseed.json")

    blind_ok = ok(blind)
    check("5.2", "patch against blind: both, neither, blind only, patch only", (32, 28, 1, 0),
          (len(base & blind_ok), len(set(l0) - base - blind_ok), len(blind_ok - base),
           len(base - blind_ok)), f"{both}L0{{,_nodelta}}.json")
    check("5.2", "upper bound on patch-only advisories (%)", 4.8,
          round(100 * (1 - 0.05 ** (1 / 61)), 1), "computed from 0 of 61")
    held = [load(f"holdout_a1/{n}.json") for n in ("L0", "L0_nodelta")]
    check("5.2", "held-out: size, patch, blind", (21, 0, 3),
          (len(held[0]), *(sum(bool(r["success"]) for r in h) for h in held)),
          "holdout_a1/L0{,_nodelta}.json")
    check("5.2", "held-out: input rejected on replay", 15,
          sum(r["reason"] == "witness_oracle_mismatch" for r in held[0]), "holdout_a1/L0.json")
    ctrl = [ok(bounded(f"ablation/{n}.json"), PP) for n in ("L0_pc_norm", "L0_nodelta_pc_crip")]
    check("5.2", "positive control: advisories the patch wins", 4, len(ctrl[0] - ctrl[1]),
          "ablation/{L0_pc_norm,L0_nodelta_pc_crip}.json")
    paired = load("pypi/classpoll_paired.json")
    mako = (RESULTS / "pypi/pathtrav_deconf_mako_20260708.log").read_text(encoding="utf-8")
    arms = re.findall(r"(?m)^\s*(aware|fair-blind)\s*:\s*vuln=.*->\s*(\w+)", mako)
    check("5.2", "PyPI: confirmed by both baselines", 6,
          sum(r["de_confounded"] for r in paired)
          + int(dict(arms) == {"aware": "CONFIRMED", "fair-blind": "CONFIRMED"}),
          "pypi/{classpoll_paired.json,pathtrav_deconf_mako_20260708.log}")

    why = [r["reason"] for c, r in l0.items() if c not in base]
    n_rej, n_none = why.count("witness_oracle_mismatch"), why.count("no_witness_in_domain")
    check("5.3", "misses: rejected on replay, no input, test setup", (15, 12, 2),
          (n_rej, n_none, len(why) - n_rej - n_none), f"{both}L0.json")
    loc = [r for r in load("eval/L_loc_oracle.json") if not r["censored"]]
    check("5.3", "supplied call: advisories, confirmed, still missed by the baseline", (19, 15, 8),
          (len(loc), sum(bool(r["success"]) for r in loc),
           sum(bool(r["success"]) and r["cve"] not in base for r in loc)), "eval/L_loc_oracle.json")
    for name, want in (("L_cs_rule", 0), ("L_cs_llm", 1)):
        check("5.3", f"held-out call repair, {name}", want,
              sum(bool(r["success"]) for r in load(f"extra_runs/holdout_a1/{name}.json")),
              f"extra_runs/holdout_a1/{name}.json")

    cmd = [r for r in load("blind_cmdinj_baseline.json") if r["member"] == "clean"]
    b, d = ({r["entry"] for r in cmd if r[k]["success"]} for k in ("blind", "delta"))
    check("5.4", "command injection: set, patch, blind, both", (22, 6, 6, 5),
          (len(cmd), len(d), len(b), len(b & d)), "blind_cmdinj_baseline.json")

    tools = {t["class"]: t for t in json.loads(
        (RESULTS / "pocgen_headtohead.json").read_text(encoding="utf-8"))}
    p, c = tools["prototype-pollution"], tools["command-injection"]
    check("5.5", "PoCGen, prototype pollution: shared, PoCGen, both, ours only", (48, 43, 25, 4),
          (p["n"], p["pocgen_total"], p["both"], p["blind_only"]), "pocgen_headtohead.json")
    check("5.5", "PoCGen, command injection: PoCGen, both", (19, 5), (c["pocgen_total"], c["both"]),
          "pocgen_headtohead.json")
    rep = json.loads((RESULTS / "eval/pocgen_replay_differential.json").read_text(
        encoding="utf-8"))["summary_differential"]
    check("5.5", "PoCGen exploits: all, usable, genuine, direct assignment", (57, 50, 31, 16),
          (rep["vuln_trigger"], rep["n_usable_fixed"], rep["genuine_differential"],
           rep["non_discriminating_direct_assign"]), "eval/pocgen_replay_differential.json")
    x = json.loads((RESULTS / "eval/pocgen_crosstab_differential.json").read_text(encoding="utf-8"))
    check("5.5", "PoCGen exploits on shared advisories, reproduced", (23, 15),
          (x["genuine_differential"], x["blind_reproduces_genuine"]),
          "eval/pocgen_crosstab_differential.json")
    bulls = {r["entry"] for r in load("extra_runs/bullseye/bullseye_differential_setA.json")
             if r["m_signature"] == "success"}
    base_pp, miss = ok(l0, PP), {c for c in l0 if l0[c]["cls"] == PP} - base
    check("5.5", "Bullseye: confirmed, Bullseye only, ours only", (36, 11, 4),
          (len(bulls), len(bulls - base_pp), len(base_pp - bulls)),
          "extra_runs/bullseye/bullseye_differential_setA.json")
    check("5.5", "Bullseye on our misses: rejected on replay, no input", (7, 4),
          tuple(sum(l0[c]["reason"] == w for c in miss & bulls)
                for w in ("witness_oracle_mismatch", "no_witness_in_domain")), "same")
    rs = json.loads((RESULTS / "extra_runs/bullseye/replay_summary.json").read_text(encoding="utf-8"))
    check("5.5", "Bullseye PoVs replayed under our oracle: all, pass", (36, 36),
          (rs["n_cases"], rs["pass_our_oracle"]), "extra_runs/bullseye/replay_summary.json")

    lf = json.loads((RESULTS / "_variants/labelfree_summary.json").read_text(encoding="utf-8"))
    check("7", "class inferred from the patch: kept", (30, 32),
          (lf["reproduced_identical_verdict"], lf["cwe_routed_confirmed"]),
          "_variants/labelfree_summary.json")
    orch = json.loads((RESULTS / "extra_runs/agentic_vs_script_live_multi.json").read_text(encoding="utf-8"))
    check("7", "LLM decides the phase order: same, runs", (25, 25),
          (orch["identical_runs"], orch["total_agent_runs"]),
          "extra_runs/agentic_vs_script_live_multi.json")

    print(f"\n{len(FAILED)} number(s) differ" + (": " + "; ".join(FAILED) if FAILED else ""))
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
