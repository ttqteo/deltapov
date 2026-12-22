"""Dispatch the un-registered census gap (18 proto + 16 cmd) to complete 107 coverage.

For each gap case: (1) materialize DTE sig + sandbox image via the dev container
if the sig is missing; (2) dispatch through run_one(backend="auto",
reflector="llm") with a best-guess starting call-shape (proto only; cmd needs
none). reflector="llm" gives the agent its FULL call-shape toolkit on the
residuals: the scoped reflect-LLM proposer (dotpath api/arg-order + server-start, Groq
120b) THEN the z3+LLM full-trigger fallback. Records to results/corpus/history.jsonl
(batch_id below) + a gap summary json. Resumable: a case already recorded is skipped.

Most of these cases are not expected to be solved. A confirm here means the LLM
synthesized the call-shape, NOT that the deterministic
method reached it -- so read gap confirms as "agent-solvable", separate from the
deterministic floor. Failure modes: reflect-LLM is scoped (can't propose constructor
/ string-input / validate paradigms); z3+LLM can write any call but runs the weak
gpt-oss-20b:free model; total.js (Joern CPG death) / jointjs (minified) fail to
materialize. Non-deterministic (LLM). The point is COMPLETE 107 coverage.

Run from deltapov/ (Docker + deltapov:dev + .env):
    python -m scripts.analysis.run_gap_dispatch
    python -m scripts.analysis.run_gap_dispatch --cves CVE-2021-4278
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
from pathlib import Path

from scripts.run_batch_dispatch import (_read_sig_dict, load_sig, load_patch_context,  # noqa: E402
                                _reflect_caller, _z3_llm, PILOT)
from deltapov.observability.recorder import RunRecorder  # noqa: E402
from deltapov.orchestrator import run_one  # noqa: E402
from deltapov.validator.docker_runner import DockerRunner  # noqa: E402
from scripts._paths import ROOT

BATCH_ID = "gap-dispatch-20260706"
RESULTS = ROOT / "results/corpus/gap_dispatch.json"

# The 34 gap cases (18 proto + 16 cmd) are defined once in eval_config.CENSUS_GAP,
# shared with run_batch_dispatch's --include-gap one-pass path. Imported here for the
# materialize path + per-case classification.
from scripts.config.eval_config import CENSUS_GAP as GAP  # noqa: E402


def has_sig(cve: str) -> bool:
    d = PILOT / cve
    return (d / "taint_signature.json").exists() or any(
        f for f in d.glob("*_dte.json") if "timing" not in f.name)


def image_tag(cfg: dict) -> str:
    return "deltapov-sandbox:" + cfg["pkg"].replace("@", "").replace("/", "-") + "-" + cfg["ver"]


def has_image(cfg: dict) -> bool:
    return subprocess.run(["docker", "image", "inspect", image_tag(cfg)],
                          capture_output=True).returncode == 0


def _dataset_arg(cve: str):
    """Dataset path for this case, relative to the repo root, or None if the case
    is not materialized here."""
    if (ROOT / "dataset" / "npm" / cve).is_dir():
        return f"dataset/npm/{cve}"
    return None


def materialize(cve: str) -> tuple[bool, str]:
    arg = _dataset_arg(cve)
    if not arg:
        return False, "no dataset entry (neither working nor census)"
    env = {**os.environ, "DELTAPOV_BACKEND": "auto", "DELTAPOV_REFLECTOR": "rule"}
    r = subprocess.run(["bash", "the dev helper script", "pilot", arg],
                       capture_output=True, text=True, env=env)
    if has_sig(cve):
        return True, "materialized"
    return False, "materialize-fail: " + " | ".join((r.stdout + r.stderr).strip().splitlines()[-2:])[:160]


def intro(cfg: dict) -> dict:
    d = {"version": cfg["ver"]}
    for k in ("api", "call_shape", "invocation", "start", "path_prefix", "dotpath_arg_order"):
        if cfg.get(k):
            d[k] = cfg[k]
    return d


def dispatch(cve: str, cfg: dict, reflect_llm, z3_llm) -> dict:
    sig = load_sig(cve, cfg)
    adv = {"cve_id": "gap_" + cve, "package": cfg["pkg"], "vuln_type": cfg.get("call_shape", "")}
    pctx = load_patch_context(cve)
    if pctx:
        adv["patch_context"] = pctx
    rec = RunRecorder(cve_id="gap_" + cve, artifacts_dir=PILOT / ("gap_" + cve),
                      history_path=PILOT / "history.jsonl")
    # reflector="llm": give the agent its FULL call-shape toolkit on the residuals --
    # the scoped reflect-LLM proposer (dotpath api/arg-order, server-start) + the
    # z3+LLM full-trigger fallback. A confirm here means the LLM synthesized the call,
    # not that the deterministic method reached it.
    v = run_one(PILOT / cve, signature=sig, advisory_override=adv, backend="auto",
                reflect_callshape=True, reflector="llm", llm=reflect_llm,
                llm_concretizer=z3_llm,
                sandbox_runner=DockerRunner(image=image_tag(cfg), timeout_seconds=90),
                sandbox_package=None, package_introspection=intro(cfg), recorder=rec)
    return {"success": bool(v.success), "cwe": str(v.cwe),
            "via": v.extra.get("dispatched_via") or v.extra.get("backend") or "?",
            "reason": v.extra.get("reason_code") or v.failure_class}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cves", default="")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    os.environ.setdefault("DELTAPOV_BATCH_ID", BATCH_ID)
    prior = json.loads(RESULTS.read_text(encoding="utf-8")) if RESULTS.exists() else {}
    cves = [c.strip() for c in args.cves.split(",") if c.strip()] or list(GAP)
    reflect_llm = _reflect_caller()   # reflector=llm: tier-1 call-shape proposer (Groq 120b)
    z3_llm = _z3_llm()                # cmd + proto-miss tier-2 full-trigger fallback

    for cve in cves:
        if cve not in GAP:
            print(f"[skip] {cve} not in gap"); continue
        if cve in prior and not args.force:
            print(f"[done] {cve}: {prior[cve]['classification']} (cached)"); continue
        cfg = {k: v for k, v in GAP[cve].items() if k != "note"}
        print(f"\n=== {cve} ({cfg['pkg']}@{cfg['ver']}, {cfg['cls']}) — {GAP[cve].get('note','')} ===", flush=True)
        mat, det = True, "sig present"
        if not has_sig(cve):
            print("  materializing…", flush=True); mat, det = materialize(cve)
        print(f"  materialize: {mat} — {det}", flush=True)
        verdict, cls = None, "not-materialized"
        if mat and has_image(cfg):
            try:
                verdict = dispatch(cve, cfg, reflect_llm, z3_llm)
                cls = "confirmed" if verdict["success"] else "not-confirmed"
                print(f"  dispatch: success={verdict['success']} via={verdict['via']} reason={verdict['reason']}", flush=True)
            except Exception as exc:  # noqa: BLE001
                verdict, cls = {"success": False, "reason": str(exc)[:90]}, "error"
                print(f"  dispatch ERROR: {exc}", flush=True)
        prior[cve] = {"pkg": cfg["pkg"], "ver": cfg["ver"], "cls": cfg["cls"],
                      "materialized": mat, "detail": det, "verdict": verdict, "classification": cls}
        RESULTS.write_text(json.dumps(prior, indent=2, default=str), encoding="utf-8")
        print(f"  => {cls}", flush=True)

    from collections import Counter
    done = {k: prior[k] for k in cves if k in prior}
    tally = Counter(v["classification"] for v in done.values())
    print("\n===== GAP DISPATCH SUMMARY =====")
    for k in ("confirmed", "not-confirmed", "not-materialized", "error"):
        hits = [c for c, v in done.items() if v["classification"] == k]
        if hits:
            print(f"  {k}: {len(hits)}  {hits}")
    print(f"  ({RESULTS})")


if __name__ == "__main__":
    main()
