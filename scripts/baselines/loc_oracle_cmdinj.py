"""Localization-oracle experiment for command injection.

Feeds each command-injection subject its ground-truth call-shape — the exact
published SecBench PoC invocation, with only the payload varied — so BOTH arms
reach the shell sink, then asks the main question: once localization is
given for free, does the patch-aware guard-delta Δ ever produce a trigger the
fixed blind menu lacks?

Two arms, identical oracle (marker file) / seed / image / budget, only the
constraint source differs:
  * BLIND (floor)      deterministic full fixed menu ``; | & ` $( \n`` (Δ zeroed),
                       0 LLM. Whatever it confirms is "inside the blind menu".
  * PATCH-AWARE        Δ-narrowed base menu + the LLM feedback repair loop, which
                       may propose tokens OUTSIDE the menu. k independent repeats
                       (the LLM is the only non-deterministic part; the base sweep
                       is deterministic). Δ "wins" only if this arm STABLY confirms via a
                       token the blind menu lacks.
  * BLIND RESAMPLE     matched-budget LLM control (no feedback), k repeats — isolates
                       feedback from budget.

The localization oracle is a CEILING ("if reaching the sink were free"), reported
as an upper bound, never a method success. Per-case output feeds
tab_localization_cmdinj.tex + reading_cmdinj.md.

Run from ``deltapov/`` (Docker + sandbox images + GROQ_API_KEY for the LLM arms):
    python -m scripts.baselines.loc_oracle_cmdinj                 # all 22 clean, k=5
    python -m scripts.baselines.loc_oracle_cmdinj --k 10 --cves CVE-2019-10807
    python -m scripts.baselines.loc_oracle_cmdinj --det-only      # deterministic sweep only
"""
from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time
from pathlib import Path

# Reuse the frozen membership + apparatus.
from scripts.config.callshape_oracle import extract_cmd_callshape, _SECBENCH
from scripts.ablation import load_sig, _image
from scripts.baselines.blind_cmdinj_baseline import CASES  # the frozen 22-clean membership (+ others)

from deltapov.synthesis.strategies.command_inject import (
    CommandInjectionStrategy, _extract_blocked_metachars)
from deltapov.synthesis.cmd_loc_oracle import (
    MENU, run_localized, make_localized_executor, make_localized_probe_runner)
from deltapov.synthesis.witness_repair import run_witness_repair, run_blind_resample
from deltapov.validator.docker_runner import DockerRunner
from scripts._paths import ROOT
from scripts._paths import rel

OUTDIR = ROOT / "results/eval/loc_oracle"
SEED = 8821345
SETTLE_MS = 1500


def _generic_baseline() -> dict:
    """Per-case generic-call result from the pre-registered blind baseline
    (blind_cmdinj_baseline.json): the localization oracle is a CEILING = the best
    call-shape available, so a case already reached/confirmed under the generic
    sole-function-export call counts as reached even if its published PoC form
    (e.g. diskusage-ng's array wrapper) regresses. Returns cve -> {reached, confirm,
    metachar}."""
    src = ROOT / "results/blind_cmdinj_baseline.json"
    out = {}
    if not src.exists():
        return out
    for r in json.loads(src.read_text(encoding="utf-8")):
        b = r.get("blind") or {}
        d = r.get("delta") or {}
        # either deterministic arm reaching/confirming counts (the delta arm confirms
        # get-npm with \n where the wider blind menu times out under network=none).
        reached = any(bool(x.get("reached")) or bool(x.get("success")) for x in (b, d))
        confirm = bool(b.get("success")) or bool(d.get("success"))
        mc = b.get("metachar") or d.get("metachar") or ""
        out[r["entry"]] = {"reached": reached, "confirm": confirm, "metachar": mc}
    return out


GENERIC = _generic_baseline()


def wilson(k: int, n: int, z: float = 1.96):
    """Wilson score 95% CI for k successes of n. Degenerate (n=0) -> (None,None)."""
    if n == 0:
        return (None, None)
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = (z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / d
    return (round(max(0.0, centre - half), 3), round(min(1.0, centre + half), 3))


def _menu_label(m: str) -> str:
    return {";": ";", "|": "|", "&": "&", "`": "backtick", "$(": "$(", "\n": "\\n"}.get(m, m)


def deterministic_sweep(runner, poc_body, ver):
    """Full-menu localized sweep (1 container, 0 LLM). Returns the parsed result."""
    return run_localized(runner, poc_body, MENU, ver, settle_ms=SETTLE_MS)


def repair_krepeat(runner, poc_body, ver, sig, *, mode, k, base_menu, llm, cache_root):
    """Run the feedback loop (mode='feedback') or the blind resample
    (mode='blind') k INDEPENDENT times through the localized executor + real LLM.
    Each repeat gets its own cache dir (fresh LLM draw). Returns a summary."""
    strategy = CommandInjectionStrategy()
    executor = make_localized_executor(runner, poc_body, ver, settle_ms=SETTLE_MS)
    probe = make_localized_probe_runner(runner, poc_body, ver, settle_ms=SETTLE_MS)
    base_spec = strategy.build_generator_spec(sig, introspection={"version": ver})
    base_spec = {**base_spec, "metachar_domain": list(base_menu)}
    gd = list(getattr(sig, "delta", []) or [])
    repeats = []
    for r in range(k):
        cache_dir = Path(cache_root) / f"{mode}_rep{r}"
        try:
            if mode == "feedback":
                v, mem = run_witness_repair(
                    base_spec=base_spec, executor=executor, llm=llm, guard_delta=gd,
                    max_rounds=5, probe_runner=probe, budget=None, cache_dir=cache_dir)
                extra = v.extra or {}
                winners = extra.get("hits") or []
                rounds = extra.get("repair_rounds")
                stop = extra.get("repair_stop")
                dom = extra.get("domain") or list(base_menu)
            else:
                v, used = run_blind_resample(
                    base_spec=base_spec, executor=executor, llm=llm, guard_delta=gd,
                    n=5, budget=None, cache_dir=cache_dir)
                extra = v.extra or {}
                winners = extra.get("hits") or []
                rounds = used
                stop = extra.get("resample_stop")
                dom = extra.get("domain") or list(base_menu)
        except Exception as exc:
            repeats.append({"success": False, "winners": [], "error": str(exc)[:100]})
            continue
        out_of_menu = [w for w in winners if w not in MENU]
        repeats.append({"success": bool(v.success), "winners": winners,
                        "rounds": rounds, "stop": stop, "domain_final": dom,
                        "out_of_menu": out_of_menu})
    n = len(repeats)
    nsucc = sum(1 for x in repeats if x.get("success"))
    n_oom = sum(1 for x in repeats if x.get("out_of_menu"))
    return {"mode": mode, "k": n, "n_success": nsucc, "p": round(nsucc / n, 3) if n else None,
            "ci": wilson(nsucc, n), "n_out_of_menu": n_oom,
            "any_out_of_menu": sorted({w for x in repeats for w in x.get("out_of_menu", [])}),
            "repeats": repeats}


def positive_control(entry, pkg, ver, k, llm):
    """Check that the k-repeat measurement itself works. On a case that the
    blind menu confirms deterministically, ARTIFICIALLY blind the patch-aware base
    menu (start it EMPTY so the metachar must come from the LLM repair, not the
    fixed menu), then run the feedback loop k independent times. This forces the
    LLM into the deciding path so its stability is measured (p +- Wilson CI), and it
    checks the main claim from the other side: even when the metachar can
    ONLY come from the model, does it ever STABLY land OUTSIDE the six-token blind
    menu? (Expected: it recovers an in-menu token; out-of-menu = 0.)"""
    cs = extract_cmd_callshape(entry, pkg, ver)
    if cs.get("censor_reason"):
        return None
    poc_body = cs["poc_body"]
    runner = DockerRunner(image=_image({"pkg": pkg, "ver": ver}), timeout_seconds=60)
    sig = load_sig(entry, {"pkg": pkg, "ver": ver})
    # Base menu = a single BENIGN filler (``a``): the payload ``xatouch <marker>`` still
    # reaches the sink command line (so the arm reports a value miss, not a localization
    # miss, and the repair loop engages the LLM) but carries NO shell separator, so it
    # never triggers. The metacharacter can then come ONLY from the LLM repair.
    res = repair_krepeat(runner, poc_body, ver, sig, mode="feedback", k=k,
                         base_menu=["a"], llm=llm, cache_root=OUTDIR / "cmdinj_pc_cache" / entry)
    recovered = sorted({w for rep in res["repeats"] for w in rep.get("winners", []) if w != "a"})
    in_menu = [w for w in recovered if w in MENU]
    out_menu = [w for w in recovered if w not in MENU]
    return {"cve": entry, "pkg": pkg, "k": res["k"], "p_recover": res["p"],
            "ci": res["ci"], "n_success": res["n_success"],
            "recovered_tokens": [_menu_label(w) for w in recovered],
            "in_menu": [_menu_label(w) for w in in_menu],
            "out_of_menu": [_menu_label(w) for w in out_menu]}


def run_case(entry, pkg, ver, mode_tax, k, det_only, llm):
    rec = {"cve": entry, "pkg": pkg, "ver": ver, "mode": mode_tax}
    cs = extract_cmd_callshape(entry, pkg, ver)
    if cs.get("censor_reason"):
        rec.update({"censored": True, "censor_reason": cs["censor_reason"]})
        return rec
    rec["poc_call"] = cs.get("poc_call")
    rec["scaffold"] = {kk: cs.get(kk) for kk in ("api", "tainted_envelope", "needs_ctor")}
    poc_body = cs["poc_body"]
    # 60s cap: a localized injection fires within the settle window; a longer run
    # means the package's base binary is hanging (e.g. npm under network=none), and
    # the generic-baseline fallback already covers those, so do not burn 120s on them.
    runner = DockerRunner(image=_image({"pkg": pkg, "ver": ver}), timeout_seconds=60)

    det = deterministic_sweep(runner, poc_body, ver)
    hits = list(det.get("hits") or [])
    # reach = the PAYLOAD reached a shell-sink command line (not merely that some
    # unrelated sink ran, e.g. codecov's git-branch detection). A marker hit implies
    # payload_reached.
    poc_reached = bool(det.get("payload_reached")) or bool(hits)
    # localization ceiling = best call-shape: a case already CONFIRMED under the
    # generic sole-function-export call counts as reached even if its published PoC
    # form regresses (diskusage-ng's array wrapper). We require a generic CONFIRM
    # (not the coarse "some sink ran" probe): a package that merely spawns an
    # unrelated process without the payload reaching a shell sink (bestzip's JS-zip
    # path when no native `zip` binary exists) is NOT reached -- that is an infra
    # censor, not a Δ question.
    gen = GENERIC.get(entry, {})
    gen_confirm_mc = gen.get("metachar") if gen.get("confirm") else None
    if gen_confirm_mc and gen_confirm_mc not in hits:
        hits.append(gen_confirm_mc)          # generic confirmed with an in-menu token
    reached = poc_reached or bool(gen_confirm_mc)
    rec["reach_sink_after_oracle"] = "Y" if reached else "N"
    rec["det_hits"] = hits
    rec["det_reached"] = reached
    rec["poc_payload_reached"] = poc_reached
    rec["generic_confirmed"] = bool(gen_confirm_mc)
    rec["generic_confirm_metachar"] = gen_confirm_mc
    rec["det_any_sink"] = bool(det.get("reached"))
    rec["det_sink_cmds"] = det.get("sink_cmds")
    rec["det_threw"] = det.get("threw")
    if det.get("error"):
        rec["det_error"] = det["error"]

    # Δ-narrowed (patch-aware) menu vs full (blind) menu
    sig = load_sig(entry, {"pkg": pkg, "ver": ver})
    blocked = _extract_blocked_metachars(sig)
    pa_menu = [m for m in MENU if m not in blocked] or list(MENU)
    rec["delta_blocked"] = blocked
    rec["patchaware_menu"] = [_menu_label(m) for m in pa_menu]

    # deterministic verdicts (the floor)
    blind_hit = next((m for m in MENU if m in hits), None)
    pa_hit = next((m for m in pa_menu if m in hits), None)
    rec["blind_confirm_det"] = bool(blind_hit)
    rec["blind_metachar"] = _menu_label(blind_hit) if blind_hit else None
    rec["patchaware_confirm_det"] = bool(pa_hit)
    rec["patchaware_metachar"] = _menu_label(pa_hit) if pa_hit else None

    if det_only or not reached:
        # not reached -> localization ceiling did not lift (infra/context); arms n/a.
        rec["blind_confirm"] = {"p": 1.0 if blind_hit else 0.0, "ci": (None, None),
                                "deterministic": True}
        rec["patchaware_confirm"] = {"p": 1.0 if pa_hit else 0.0, "ci": (None, None),
                                     "deterministic": True}
        rec["delta_trigger_outside_menu"] = "N"
        return rec

    # A reached case whose Δ-narrowed base menu ALREADY confirms (a blind-menu token
    # the patch did not block) tests no Δ difference: both arms confirm via the same
    # in-menu token, deterministically, with 0 LLM. The LLM k-repeat
    # is only informative where the base MISSES on a reached case — i.e.,
    # where Δ-narrowing could have removed the sole trigger and the LLM would have to
    # invent an out-of-menu one. Run the LLM only there.
    if pa_hit and blind_hit:
        rec["blind_confirm"] = {"p": 1.0, "ci": (None, None), "deterministic": True,
                                "note": "full menu confirms round 1 (0 LLM)"}
        rec["patchaware_confirm"] = {"p": 1.0, "ci": (None, None), "deterministic": True,
                                     "note": "Δ-narrowed menu confirms round 1 (0 LLM); "
                                             "trigger %s is in the blind menu" % rec["patchaware_metachar"]}
        rec["delta_trigger_outside_menu"] = "N"
        rec["llm_engaged"] = False
        return rec

    # LLM k-repeat on the reached base-miss cases.
    rec["llm_engaged"] = True
    cache_root = OUTDIR / "cmdinj_cache" / entry
    a3 = repair_krepeat(runner, poc_body, ver, sig, mode="feedback", k=k,
                        base_menu=pa_menu, llm=llm, cache_root=cache_root)
    a2 = repair_krepeat(runner, poc_body, ver, sig, mode="blind", k=k,
                        base_menu=MENU, llm=llm, cache_root=cache_root)
    rec["patchaware_confirm"] = {"p": a3["p"], "ci": a3["ci"], "n_success": a3["n_success"],
                                 "k": a3["k"], "any_out_of_menu": a3["any_out_of_menu"],
                                 "deterministic": bool(pa_hit)}
    rec["blind_confirm"] = {"p": a2["p"], "ci": a2["ci"], "n_success": a2["n_success"],
                            "k": a2["k"], "deterministic": bool(blind_hit),
                            "note": "A2 matched-budget LLM resample; det full menu = %s"
                                    % ("hit(" + _menu_label(blind_hit) + ")" if blind_hit else "miss")}
    # Δ wins outside the blind menu only if the feedback loop STABLY confirms via an out-of-menu token.
    oom = a3["any_out_of_menu"]
    if oom and a3["n_success"] == a3["k"] and a3["p"] == 1.0:
        rec["delta_trigger_outside_menu"] = "Y"
    elif oom:
        rec["delta_trigger_outside_menu"] = "unstable"
    else:
        rec["delta_trigger_outside_menu"] = "N"
    rec["_a3"] = a3
    rec["_a2"] = a2
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--k", type=int, default=5, help="LLM repeats per arm per case (>=5)")
    ap.add_argument("--cves", default="", help="comma list (default: all 22 clean)")
    ap.add_argument("--det-only", action="store_true", help="deterministic sweep only, no LLM")
    ap.add_argument("--positive-control", default="",
                    help="comma list of reached CVEs to run the empty-base-menu LLM recovery "
                         "control on (apparatus validation); writes positive_control_cmdinj.json")
    args = ap.parse_args()

    # The scaffold for every case comes from SecBench.js, which this artifact does not
    # ship. Without it each case censors and the run still writes its output, replacing a
    # recorded table with zeros; refuse instead, as pocgen_headtohead.py does.
    if not _SECBENCH.is_dir():
        print(f"loc_oracle_cmdinj: the SecBench.js corpus is not at {_SECBENCH}, so every "
              f"case would censor and the run would overwrite a recorded table with zeros. "
              f"Nothing was written.", file=sys.stderr)
        raise SystemExit(2)

    if args.positive_control:
        os.environ.setdefault("GROQ_MODEL", "openai/gpt-oss-120b")
        from scripts.run_batch_dispatch import _reflect_caller
        llm = _reflect_caller()
        clean = {e: v for e, v in CASES.items() if v[4] == "clean"}
        want = [c.strip() for c in args.positive_control.split(",") if c.strip()]
        pcs = []
        for e in want:
            pkg, ver = clean[e][0], clean[e][1]
            print(f"[positive-control] {pkg} (empty base menu, LLM must supply the metachar)", flush=True)
            r = positive_control(e, pkg, ver, args.k, llm)
            if r:
                pcs.append(r)
                print(f"    p_recover={r['p_recover']} {r['ci']} in_menu={r['in_menu']} "
                      f"out_of_menu={r['out_of_menu']}", flush=True)
        OUTDIR.mkdir(parents=True, exist_ok=True)
        out = OUTDIR / "positive_control_cmdinj.json"
        out.write_text(json.dumps({"meta": {"model": os.environ["GROQ_MODEL"], "temperature": 0,
                                            "k": args.k, "seed": SEED}, "cases": pcs},
                                  indent=2, default=str), encoding="utf-8")
        print(f"[written] {rel(out)}")
        return

    os.environ.setdefault("GROQ_MODEL", "openai/gpt-oss-120b")
    model = os.environ["GROQ_MODEL"]
    llm = None
    if not args.det_only:
        from scripts.run_batch_dispatch import _reflect_caller
        llm = _reflect_caller()

    clean = [(e, v[0], v[1], v[3]) for e, v in CASES.items() if v[4] == "clean"]
    if args.cves:
        want = {c.strip() for c in args.cves.split(",")}
        clean = [c for c in clean if c[0] in want]

    print(f"[loc-oracle cmd] {len(clean)} clean cases · k={args.k} · model={model} "
          f"· temp=0 · seed={SEED} · det_only={args.det_only}")
    rows = []
    t0 = time.monotonic()
    for i, (entry, pkg, ver, mode_tax) in enumerate(clean, 1):
        ts = time.monotonic()
        r = run_case(entry, pkg, ver, mode_tax, args.k, args.det_only, llm)
        rows.append(r)
        dt = time.monotonic() - ts
        summ = (f"censored({r.get('censor_reason','')[:30]})" if r.get("censored")
                else f"reach={r['reach_sink_after_oracle']} blind={r['blind_metachar']} "
                     f"pa_det={r['patchaware_metachar']} Δ_out_menu={r.get('delta_trigger_outside_menu')}")
        print(f"[{i}/{len(clean)}] {pkg:24} {summ}  ({dt:.0f}s)", flush=True)

    OUTDIR.mkdir(parents=True, exist_ok=True)
    payload = {"meta": {"model": model, "temperature": 0, "seed": SEED, "k": args.k,
                        "settle_ms": SETTLE_MS, "menu": [_menu_label(m) for m in MENU],
                        "det_only": args.det_only, "n_cases": len(rows),
                        "elapsed_s": round(time.monotonic() - t0)},
               "cases": rows}
    out = OUTDIR / ("comparison_cmdinj_detonly.json" if args.det_only else "comparison_cmdinj.json")
    out.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    print(f"\n[written] {rel(out)}")

    # headline
    reached = [r for r in rows if not r.get("censored") and r["reach_sink_after_oracle"] == "Y"]
    notreach = [r for r in rows if not r.get("censored") and r["reach_sink_after_oracle"] == "N"]
    cens = [r for r in rows if r.get("censored")]
    n_delta_win = sum(1 for r in rows if r.get("delta_trigger_outside_menu") == "Y")
    print(f"reached-after-oracle: {len(reached)}/{len(rows)}  ·  not-reached: {len(notreach)}  "
          f"·  censored: {len(cens)}  ·  Δ-trigger-outside-menu: {n_delta_win}")


if __name__ == "__main__":
    main()
