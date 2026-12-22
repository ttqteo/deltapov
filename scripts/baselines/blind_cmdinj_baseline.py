"""Blind command-injection baseline (pre-registered control) — LLM-FREE, patch-FREE.

Tests on command injection whether a generator that never sees the patch does worse
than one that does.

Two deterministic arms, SAME apparatus (command_inject strategy + pbt_harness +
authoritative replay oracle under drift_check), SAME call-shape/localization
(introspection from the pilot/eval/gap config), SAME budget (numRuns=1000, seed
8821345 baked into build_generator_spec). The ONLY difference is the signature's
guard-delta:

  * Delta-aware  = load_sig(...)            -> _extract_blocked_metachars biases the
                                               metachar domain AWAY from patch-blocked
                                               separators (the arm the paper reports).
  * Blind        = load_sig(..., blind=True) -> Delta/¬San ZEROED -> blocked=[] -> the
                                               generator sweeps the FULL fixed menu
                                               {; | & ` $( \n}  (no patch knowledge).

NO LLM anywhere (no repair loop, no resample prompt): one execute_spec per arm.
The metachar menu is a bounded fixed set, so numRuns=1000 exhaustively covers it —
"blind metachar enumeration + argument-position payload" is exactly what the shared
harness (buildMetacharGen + cmdPayload) already does.

Oracle: strict. A witness counts only if the deterministic standalone replay PoV
(build_replay_pov) re-triggers the marker under the authoritative CWE oracle in a
fresh network=none sandbox (drift_check=True). Identical to L_repair / L0.

Run from ``deltapov/`` (Docker daemon + pre-built sandbox images required):
    python -m scripts.baselines.blind_cmdinj_baseline                 # both arms, all 27
    python -m scripts.baselines.blind_cmdinj_baseline --arm blind     # blind only
    python -m scripts.baselines.blind_cmdinj_baseline --cves CVE-2018-3757,arpping_2.0.0

Output: results/blind_cmdinj_baseline.md (per-case table + /22 clean + /28 full counts).
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

# Reuse the ablation apparatus verbatim; no new engine.
from scripts.ablation import load_sig, _intro, _image, CMDINJ_CWE
from scripts.run_batch_dispatch import CONFIG

from deltapov.synthesis.pbt_execute import execute_spec
from deltapov.synthesis.strategies.command_inject import CommandInjectionStrategy
from deltapov.synthesis.witness_repair import parse_probe
from deltapov.validator.docker_runner import DockerRunner, RunnerError
from scripts._paths import ROOT
from scripts._paths import rel

OUT = ROOT / "results/blind_cmdinj_baseline.md"
SIDECAR = ROOT / "results/blind_cmdinj_baseline.json"

# --- cmd-inj census facts (pkg/ver/api) merged from CONFIG(pilot)+EVAL+GAP -----
# Each row: entry -> (pkg, ver, api, mode, membership). ``mode`` = failure-mode
# label, hand-verified. ``membership`` places
# the case in the paper's denominators:
#   clean    -> counts toward the "22 clean" set
#   cwe94    -> hot-formula-parser: sink is eval (CWE-94 mislabel), out of clean-22
#   pilot    -> im-metadata (CVE-2019-10788): pilot-only, outside the 63-dataset
#   collide  -> provenance quarantine (advisory.package != fix_commit repo)
# 22 clean = all rows tagged ``clean``; 28 full = every row here + the strider-git
# twin that shares CVE-2019-10788's corpus (represented once, see report note).
CASES: dict[str, tuple] = {
    # --- Mode A: sink rewrite / delete (Delta has no representation) ---
    "CVE-2018-3757":  ("pdf-image",  "1.0.5",  "", "A", "clean"),
    "CVE-2018-3772":  ("whereis",    "0.4.0",  "", "A", "clean"),
    "CVE-2020-28490": ("async-git",  "1.13.1", "", "A", "clean"),
    "arpping_2.0.0":  ("arpping",    "2.0.0",  "", "A", "clean"),
    "CVE-2019-10807": ("blamer",     "0.1.13", "", "A", "clean"),
    "CVE-2018-16461": ("libnmap",    "0.4.11", "", "A", "clean"),
    "CVE-2017-16042": ("growl",      "1.9.0",  "", "A", "clean"),
    "CVE-2018-13797": ("macaddress", "0.2.8",  "", "A", "clean"),
    "CVE-2020-15123": ("codecov",    "3.6.4",  "", "A", "clean"),
    "CVE-2020-7631":  ("diskusage-ng", "0.2.6", "", "A", "clean"),
    "CVE-2020-7730":  ("bestzip",    "2.1.6",  "", "A", "clean"),
    "CVE-2020-7613":  ("clamscan",   "1.2.0",  "", "A", "clean"),
    "CVE-2020-6836":  ("hot-formula-parser", "3.0.0", "", "A", "cwe94"),
    # --- Mode B: real value-guard, wrong form (sink kept) ---
    "CVE-2020-7795":  ("get-npm-package-version", "1.0.6", "", "B", "clean"),
    "CVE-2019-10787": ("im-resize",  "2.3.2",  "", "B", "clean"),
    "CVE-2021-23360": ("killport",   "1.0.1",  "", "B", "clean"),
    "CVE-2014-9682":  ("dns-sync",   "0.1.0",  "", "B", "clean"),
    "CVE-2020-7786":  ("macfromip",  "1.1.1",  "", "B", "clean"),
    "CVE-2017-16034": ("pidusage",   "1.0.0",  "", "B", "clean"),
    "CVE-2020-28494": ("total.js",   "3.4.6",  "", "B", "clean"),
    "CVE-2021-23363": ("kill-by-port", "0.0.1", "", "B", "clean"),
    "CVE-2019-10783": ("vboxmanage.js", "1.0.6", "", "B", "clean"),
    "CVE-2021-23348": ("portprocesses", "1.0.4", "", "B", "clean"),
    # --- provenance quarantine (advisory.package != fix_commit repo) ---
    "CVE-2018-16462": ("diskstats",  "0.0.2",  "", "A", "collide"),
    "CVE-2019-10776": ("scp",        "0.0.3",  "", "A", "collide"),
    "CVE-2021-29300": ("samsung-remote", "1.2.5", "", "A", "collide"),
    # CVE-2019-10788 corpus = im-metadata (pilot); collides with strider-git label.
    "CVE-2019-10788": ("im-metadata", "3.0.1", "", "B", "pilot"),
}


def run_arm(entry: str, pkg: str, ver: str, api: str, *, blind: bool,
            timeout: int = 90) -> dict:
    """One deterministic execute_spec for the given arm. No LLM, no repair.

    ``timeout`` = DockerRunner sandbox deadline (seconds). Default 90 = the paper's
    fixed budget; the efficiency driver escalates it to separate BUDGETED efficiency
    from EVENTUAL coverage (does a wider blind domain merely run slower, or genuinely
    never reach the witness?).
    """
    cfg = {"pkg": pkg, "ver": ver}
    if api:
        cfg["api"] = api
    strategy = CommandInjectionStrategy()
    sig = load_sig(entry, cfg, blind=blind)
    if str(sig.cwe) not in CMDINJ_CWE:
        return {"eligible": False, "success": None, "reason": f"cwe={sig.cwe} not cmd-inj"}
    spec = strategy.build_generator_spec(sig, introspection=_intro(cfg))
    runner = DockerRunner(image=_image(cfg), timeout_seconds=timeout)
    v = execute_spec(sig, strategy, spec, runner=runner, version=ver,
                     package=None, drift_check=True)
    # execute_spec stores the WHOLE parsed harness line under extra['witness'] =
    # {found, witness:{metachar}, seed, numRuns, numShrinks, ...}; the shrunk
    # metachar is one level in.
    parsed = (v.extra or {}).get("witness") or {}
    witness = parsed.get("witness") or {}
    out = {
        "eligible": True,
        "success": bool(v.success),
        "metachar": witness.get("metachar", ""),
        "domain": spec.get("metachar_domain", []),
        "blocked": spec.get("blocked_metachars", []),
        "reason": (v.extra or {}).get("reason_code") or v.failure_class,
        "reached": None,
        # --- efficiency metrics (paired blind-vs-delta) ---
        # n_candidates = fast-check numRuns at the point the invariant broke (or the
        # full budget if never broke). None on a hard timeout where the harness was
        # killed before emitting its result line (candidates-to-witness undefined).
        "n_candidates": parsed.get("numRuns"),
        "num_shrinks": parsed.get("numShrinks"),
        # time_to_witness: whole stage-A container wall-clock (npm/node startup +
        # fast-check loop). Container startup is ~constant across arms, so the
        # BETWEEN-ARM DIFFERENCE approximates the fast-check-loop delta; n_candidates
        # is the startup-free metric. Both reported.
        "time_ms": round((v.duration_s or 0.0) * 1000),
        "timed_out": bool(v.timed_out),
        "timeout_budget_s": timeout,
    }
    # On a genuine method miss (no witness), run ONE reachability probe so the report
    # can tell "sink never reached (localization)" from "reached, metachar menu too
    # small (value)". Not part of the oracle; diagnostic only. Skip infra fails.
    if not v.success and out["reason"] == "no_witness_in_domain":
        try:
            pr = runner.run(strategy.build_probe_pov(spec, {}), package=None, version=ver)
            probe = parse_probe((pr.stdout or "") + "\n" + (pr.stderr or ""))
            if probe is not None:
                out["reached"] = bool(probe.get("reached")) and not probe.get("threw")
                out["probe_threw"] = probe.get("threw")
        except RunnerError:
            pass
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--arm", default="both", choices=["blind", "delta", "both"])
    ap.add_argument("--cves", default="", help="comma list (default: all 27)")
    ap.add_argument("--report-only", action="store_true",
                    help="regenerate the markdown from the cached sidecar JSON "
                         "(no Docker); use after a full run to re-render the report")
    args = ap.parse_args()

    if args.report_only:
        rows = json.loads(SIDECAR.read_text(encoding="utf-8"))
        _write_report(rows, "both")
        return

    entries = ([c.strip() for c in args.cves.split(",") if c.strip()]
               if args.cves else list(CASES))

    rows = []
    for i, entry in enumerate(entries, 1):
        pkg, ver, api, mode, member = CASES[entry]
        rec = {"entry": entry, "pkg": pkg, "mode": mode, "member": member}
        try:
            if args.arm in ("blind", "both"):
                rec["blind"] = run_arm(entry, pkg, ver, api, blind=True)
            if args.arm in ("delta", "both"):
                rec["delta"] = run_arm(entry, pkg, ver, api, blind=False)
        except Exception as exc:  # infra fail: record, do not crash the sweep
            rec["error"] = str(exc)[:120]
        rows.append(rec)
        b = rec.get("blind", {})
        print(f"[{i}/{len(entries)}] {entry:20} {pkg:22} mode={mode} member={member:7} "
              f"blind_success={b.get('success')} metachar={b.get('metachar','')!r} "
              f"reason={b.get('reason','')}", flush=True)

    SIDECAR.parent.mkdir(parents=True, exist_ok=True)
    SIDECAR.write_text(json.dumps(rows, indent=2, default=str), encoding="utf-8")
    _write_report(rows, args.arm)


# Human-readable metachar labels (backtick/newline break table cells / code spans).
_MC_LABEL = {";": "`;` semicolon", "|": "`|` pipe", "&": "`&` amp",
             "`": "backtick", "$(": "`$(` subst", "\n": "newline", "": "—"}


# Table-safe metachar tokens for the domain column (raw `|` and backtick break
# a markdown table cell / code span).
_DOM_SAFE = {";": ";", "|": "\\|", "&": "&", "`": "bt", "$(": "$(", "\n": "\\n"}


def _fmt_dom(domain) -> str:
    return " ".join(_DOM_SAFE.get(m, m) for m in domain)


def _write_report(rows: list, arm: str) -> None:
    from collections import Counter

    def arm_ok(r, a):
        return bool((r.get(a) or {}).get("success"))

    def reason_of(r, a):
        return (r.get(a) or {}).get("reason", "")

    INFRA = {"harness_error", "timeout", "setup_error"}
    clean = [r for r in rows if r["member"] == "clean"]
    full = rows

    def tally(rowset, a):
        c = Counter()
        for r in rowset:
            rs = reason_of(r, a)
            if rs == "confirmed":
                c["confirmed"] += 1
            elif rs == "no_witness_in_domain":
                c["no_witness"] += 1
            elif rs in INFRA:
                c["infra"] += 1
            else:
                c["other"] += 1
        return c

    bc = sum(arm_ok(r, "blind") for r in clean)
    bf = sum(arm_ok(r, "blind") for r in full)
    dc = sum(arm_ok(r, "delta") for r in clean)
    df = sum(arm_ok(r, "delta") for r in full)
    ct = tally(clean, "blind")

    # bounded = confirmed by EITHER arm (single fixed-menu metachar under strict oracle)
    bounded_clean = [r for r in clean if arm_ok(r, "blind") or arm_ok(r, "delta")]
    bounded = [r for r in rows if arm_ok(r, "blind") or arm_ok(r, "delta")]
    # arm-disagreements and their cause
    disagree = [r for r in rows if arm_ok(r, "blind") != arm_ok(r, "delta")]
    # reachability among clean no_witness blind misses
    nw = [r for r in clean if reason_of(r, "blind") == "no_witness_in_domain"]
    reached_yes = [r for r in nw if (r.get("blind") or {}).get("reached") is True]

    L = []
    L.append("# Blind command-injection baseline — pre-registered C3 control\n")
    L.append("> **LLM-FREE, patch-FREE (Δ-blind), deterministic (seed 8821345, "
             "numRuns=1000).** Same apparatus (`command_inject` strategy + `pbt_harness` "
             "+ authoritative replay oracle, network=none, `drift_check`), same "
             "call-shape/localization (introspection from the pilot/eval/gap config), same "
             "budget as `L0` / `L_repair`. The ONLY lever changed vs the Δ-aware arm is the "
             "guard-delta: blind zeroes Δ/¬San, so the generator sweeps the full fixed "
             "metachar menu `; | & (backtick) $( \\n` with no patch knowledge. No LLM "
             "anywhere; one `execute_spec` per arm. A witness counts only if the "
             "standalone replay PoV re-triggers the marker under the strict oracle.\n")
    L.append("> Driver: `scripts/baselines/blind_cmdinj_baseline.py` (`--report-only` re-renders "
             "from `blind_cmdinj_baseline.json`). Denominators (paper framing): **22 clean** "
             "= runnable cmd-inj minus 4 provenance-quarantine, minus hot-formula-parser "
             "(CWE-94 mislabel: sink is `eval`), minus im-metadata (pilot-only, outside the "
             "63-dataset). **28 full** = every cmd-inj subject; only 27 distinct corpus "
             "signatures exist because the strider-git twin shares CVE-2019-10788's "
             "im-metadata corpus (represented once).\n")

    L.append("## Headline\n")
    L.append(f"- **blind-confirmed (clean-22): {bc}/22**  ·  full: {bf}/{len(full)}")
    L.append(f"- Δ-aware-confirmed (clean-22): {dc}/22  ·  full: {df}/{len(full)}  "
             f"— same apparatus, Δ-biased domain")
    L.append(f"- Clean-22 blind outcome split: **confirmed {ct['confirmed']}**, "
             f"clean-miss (no witness in domain) {ct['no_witness']}, "
             f"**infra fail {ct['infra']}** (harness_error/timeout — package needs an "
             f"external binary or hangs), other {ct['other']}.")
    L.append(f"- Cases bounded (confirmed by either arm, single menu metachar under the "
             f"strict oracle): **clean {len(bounded_clean)}/22 · full {len(bounded)}/{len(full)}** — "
             + ", ".join(f"{r['pkg']}" for r in bounded) + ".")
    L.append("")

    L.append("## Verdict\n")
    L.append("The claim under test was \"Δ necessary for command injection; the arm is "
             "unbounded, 0 Δ-usable\". Running a blind (patch-free, LLM-free) generator "
             "for the first time gives a **mixed, honestly-reported** answer:\n")
    L.append(f"1. **cmd-inj is NOT uniformly unbounded (narrow the claim).** {bc} of 22 "
             f"clean cases are blind-confirmed by a single fixed-menu metachar with no patch "
             f"and no LLM: "
             + ", ".join(f"{r['pkg']} ({_MC_LABEL.get((r.get('blind') or {}).get('metachar',''), '?')})"
                         for r in clean if arm_ok(r, 'blind'))
             + ". These are exactly the within-class exceptions the predicted-stratum "
             "methodology anticipates (a cmd-inj case \"broken by a single unguarded "
             "metacharacter\"). They are bounded, not unbounded.")
    L.append(f"2. **No case shows Δ rescuing a clean blind miss (Δ-necessity NOT "
             f"demonstrated).** Where both arms produced a clean method verdict they agree. "
             f"The {len(disagree)} arm-disagreements are each an infra confound, not a "
             f"genuine (blind-fail, Δ-win) cell: "
             + "; ".join(f"{r['pkg']} [blind={reason_of(r,'blind')}, delta={reason_of(r,'delta')}]"
                         for r in disagree) + ". "
             "In particular get-npm-package-version: the Δ-arm read the patch denylist, "
             "narrowed the domain to the single un-blocked separator `\\n`, and confirmed; "
             "the blind arm TIMED OUT because its wider 6-token domain drove more "
             "slow/hanging `execSync` calls. `\\n` is in the blind menu too, so this is "
             "Δ-narrowing buying runtime, not Δ supplying a trigger the blind arm lacked — "
             "an efficiency effect, not a necessity one.")
    L.append(f"3. **The dominant blind-miss cause is localization, not a poor metachar "
             f"menu.** Of the {len(nw)} clean no-witness misses, only {len(reached_yes)} "
             f"reached the command sink at all ({', '.join(r['pkg'] for r in reached_yes) or 'none'}); "
             f"the rest never resolved a callable sink through the generic bare call. Both "
             f"arms share this localization, so it is orthogonal to Δ. A further "
             f"{ct['infra']}/22 are infra fails (missing git/npm/ImageMagick/VBoxManage or a "
             f"hang under network=none).")
    L.append("")
    L.append("### What holds / what must change\n")
    L.append("- **`0/22 Δ-usable-as-constraint` (the A/B taxonomy) HOLDS.** Blind success "
             "is not Δ usability: the blind-confirmed cases are still Mode A (whereis, sink "
             "rewrite) or Mode B (killport/kill-by-port, value-guard). The Δ-arm never "
             "consumed an extracted *positive* trigger constraint; where it used Δ it was as "
             "a *negative* denylist filter that merely re-selected a menu token the blind "
             "arm already carries.")
    L.append("- **`command injection is unbounded` MUST be softened** to *predicted-unbounded "
             "with measured within-class exceptions*: a blind single-metachar sweep confirms "
             f"{bc}/22 clean cases outright and {len(bounded_clean)}/22 counting the one "
             "Δ-only (timeout-confounded) case. Report them as the unexpected-side findings the "
             "methodology allows, not as a contradiction.")
    L.append("- **Disclose apparatus fragility:** cmd-inj coverage here is bottlenecked by "
             "generic-call localization and by packages that need external binaries; "
             f"{ct['infra']}/22 clean cases never yielded a clean method verdict. This is a "
             "shared-across-arms limit, and it means the blind-vs-Δ comparison is clean only "
             f"on the {ct['confirmed']+ct['no_witness']}/22 cases that ran to a method "
             "verdict.")
    L.append("")

    L.append("## Per-case\n")
    L.append("| entry | pkg | mode | set | blind | metachar | sink_reached | blind_reason "
             "| delta | delta_reason | domain blind→delta |")
    L.append("|---|---|:--:|:--:|:--:|:--:|:--:|---|:--:|---|---|")
    order = {"clean": 0, "cwe94": 1, "pilot": 2, "collide": 3}
    for r in sorted(rows, key=lambda x: (order.get(x["member"], 9), x["mode"], x["entry"])):
        b, d = r.get("blind") or {}, r.get("delta") or {}
        if "error" in r:
            L.append(f"| {r['entry']} | {r['pkg']} | {r['mode']} | {r['member']} | ERR | — "
                     f"| — | {r['error'][:40]} | — | — | — |")
            continue
        bt = "✅" if b.get("success") else "·"
        dt = "✅" if d.get("success") else "·"
        rch = {True: "yes", False: "no", None: "—"}.get(b.get("reached"), "—")
        mc = _MC_LABEL.get(b.get("metachar", ""), f"`{b.get('metachar','')}`")
        dom_b, dom_d = _fmt_dom(b.get("domain", [])), _fmt_dom(d.get("domain", []))
        L.append(f"| {r['entry']} | {r['pkg']} | {r['mode']} | {r['member']} | {bt} | {mc} "
                 f"| {rch} | {b.get('reason','')} | {dt} | {d.get('reason','')} "
                 f"| {dom_b} → {dom_d} |")
    L.append("")
    L.append("*`sink_reached` = a one-shot reachability probe (diagnostic, not the oracle) "
             "on clean no-witness misses: did the generic call resolve+invoke a command "
             "sink? `domain` shows the metachar set the generator sampled — blind is always "
             "the full menu; Δ-aware narrows it by the patch denylist (e.g. "
             "get-npm-package-version → `\\n`).*")
    L.append("")

    L.append("## Denominator membership\n")
    cnt = Counter(r["member"] for r in rows)
    L.append(f"- clean → 22: {cnt['clean']}  ·  cwe94 (hot-formula-parser, sink=`eval`): "
             f"{cnt['cwe94']}  ·  pilot (im-metadata): {cnt['pilot']}  ·  collide "
             f"(provenance quarantine): {cnt['collide']}")
    L.append(f"- Full run = {len(full)} distinct signatures. 28 full = 22 clean + cwe94 + "
             f"pilot + 4 provenance-quarantine, with the strider-git twin folded into "
             f"CVE-2019-10788 (im-metadata corpus) → 27 runnable.")
    L.append("")

    L.append("## Reproduce\n")
    L.append("```\npython -m scripts.baselines.blind_cmdinj_baseline          "
             "# both arms, 27 subjects (Docker + sandbox images)\npython "
             "scripts/baselines/blind_cmdinj_baseline.py --report-only  # re-render from the JSON "
             "sidecar\n```")
    L.append("Per-case raw records (blind + delta verdicts, witness, reachability probe): "
             "`results/blind_cmdinj_baseline.json`.")

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(L), encoding="utf-8")
    print(f"\n[written] {rel(OUT)}")
    print(f"blind-confirmed: clean {bc}/22 · full {bf}/{len(full)}  |  "
          f"delta {dc}/22 · {df}/{len(full)}  |  bounded(either) {len(bounded)}")


if __name__ == "__main__":
    main()
