r"""Call repair by the LLM (layer ``L_cs_llm``) with Claude Opus 4.8 and DeepSeek V4.1 Flash.

The layer is ``ablation.run_case`` itself: prompt text, oracle, seed, image and the 90 s timeout
are those of the gpt-oss-120b run. This driver only selects the provider and records, per case:

  - the model's proposed call, read back from the layer's own replay cache,
  - whether the confirmed call came from the model or from the rule sweep it falls back to,
  - whether the reply was a refusal (stop_reason=refusal, or no JSON object in the reply),
  - tokens in and out, from the provider's usage block,
  - whether a Docker run hit the 90 s deadline, so that a miss caused by the deadline can be told
    apart from a verdict of the oracle.

The recording wraps httpx.Client.post, DockerRunner.run and two ablation helpers, in this process
only.

Run from the repository root (Docker, plus ANTHROPIC_API_KEY or RIVER_API_KEY in the environment
or in .env):

    REFLECT_PROVIDER=anthropic REFLECT_MODEL=claude-opus-4-8 \
      python -m scripts.extra_runs_nov.frontier_llm_run --set a1_boundary \
      --model-tag opus48 --out-dir results-rerun/holdout/llm_opus48 \
      --summary results-rerun/holdout/L_cs_llm_opus48.json
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

import httpx

LLM_CALLS: list[dict] = []
DOCKER_RUNS: list[dict] = []
INTROSPECT: list[dict] = []
PROPOSE_ERR: list[str] = []

# USD per 1M tokens. Opus 4.8: Anthropic list price. DeepSeek through River: a deliberately
# high placeholder used only for the spending cap, not a quoted price.
PRICES = {"anthropic": (5.0, 25.0), "river": (0.5, 2.0)}


class RecordingClient(httpx.Client):
    def post(self, url, *a, **kw):
        t0 = time.monotonic()
        r = super().post(url, *a, **kw)
        rec = {"url": str(url), "status": r.status_code, "t_s": round(time.monotonic() - t0, 2)}
        try:
            d = r.json()
            u = d.get("usage") or {}
            rec["in"] = u.get("input_tokens", u.get("prompt_tokens")) or 0
            rec["out"] = u.get("output_tokens", u.get("completion_tokens")) or 0
            rec["model"] = d.get("model")
            if "choices" in d:
                ch = (d.get("choices") or [{}])[0]
                rec["stop_reason"] = ch.get("finish_reason")
                rec["reply"] = ((ch.get("message") or {}).get("content") or "")[:2000]
            else:
                rec["stop_reason"] = d.get("stop_reason")
                rec["stop_details"] = d.get("stop_details")
                rec["reply"] = "".join(b.get("text", "") for b in (d.get("content") or [])
                                       if b.get("type") == "text")[:2000]
            if r.status_code >= 400:
                rec["error"] = json.dumps(d)[:500]
        except Exception as exc:  # non-JSON body: keep the status, flag it
            rec["parse_error"] = str(exc)[:200]
            rec["in"] = rec["out"] = 0
        LLM_CALLS.append(rec)
        return r


def _install_hooks(A) -> None:
    from deltapov.validator import docker_runner as DR
    orig_run = DR.DockerRunner.run

    def run(self, *a, **kw):
        res = orig_run(self, *a, **kw)
        DOCKER_RUNS.append({"timed_out": bool(getattr(res, "timed_out", False)),
                            "duration_s": getattr(res, "duration_s", None),
                            "deadline_s": self.timeout})
        return res
    DR.DockerRunner.run = run

    orig_intro = A.introspect_exports

    def introspect(image, package, **kw):
        desc = orig_intro(image, package, **kw)
        INTROSPECT.append({"image": image, "n_paths": len((desc or {}).get("paths", []))})
        return desc
    A.introspect_exports = introspect

    orig_prop = A.llm_propose_dotpath

    def propose(*a, **kw):
        try:
            return orig_prop(*a, **kw)
        except Exception as exc:  # ablation swallows this; record it before it does
            PROPOSE_ERR.append(f"{type(exc).__name__}: {exc}"[:300])
            raise
    A.llm_propose_dotpath = propose


def _via(row: dict, llm_invoked: bool):
    """Where a confirmed case got its call from.
    dot-path: ``llm`` (model proposal confirmed) or ``sweep`` (rule grid fallback).
    non-dot-path (run_one): the model is asked only AFTER the default call misses, so a
    confirmed case with a model call was confirmed on the model's proposal
    (``llm_reflect``); without a model call it is the package ``default``."""
    if not row.get("success"):
        return None
    found = row.get("callshape_found")
    if isinstance(found, dict):
        return "llm" if found.get("via") == "llm" else "sweep"
    return "llm_reflect" if llm_invoked else "default"


def _case_extras(A, cve: str, row: dict, calls, runs, intro, perr, price) -> dict:
    sfx = A._pm_suffix()
    dot = A.ABL / f"L_cs_llm_dotpath_{cve}{sfx}.json"
    cs = A.ABL / f"L_cs_llm_callshape_{cve}{sfx}.json"
    cache = dot if dot.exists() else (cs if cs.exists() else None)
    proposal = json.loads(cache.read_text(encoding="utf-8")) if cache else None
    via = _via(row, bool(calls))
    refusal = any(c.get("stop_reason") == "refusal" for c in calls) or any(
        c.get("status") == 200 and c.get("reply") is not None and "{" not in c["reply"]
        for c in calls)
    tin = sum(c.get("in", 0) for c in calls)
    tout = sum(c.get("out", 0) for c in calls)
    n_to = sum(1 for r in runs if r["timed_out"])
    return {
        "llm_invoked": bool(calls),
        "llm_proposal": proposal,           # {} == model gave nothing usable
        "via": via,
        "refusal": refusal,
        "llm_http_status": [c.get("status") for c in calls],
        "llm_stop_reason": [c.get("stop_reason") for c in calls],
        "llm_reply": [c.get("reply") for c in calls],
        "llm_propose_error": perr or None,
        "tokens_in": tin, "tokens_out": tout,
        "usd": round(tin / 1e6 * price[0] + tout / 1e6 * price[1], 5),
        "introspect_paths": [i["n_paths"] for i in intro],
        "docker_runs": len(runs),
        "docker_timeouts": n_to,
        # a miss is NOT a clean verdict if any Docker run hit the 90 s deadline, or the
        # 30 s export introspection came back empty (the model then never gets asked).
        "introspect_failed": any(i["n_paths"] == 0 for i in intro),
        "timeout_affected": (not row.get("success")) and (
            n_to > 0 or any(i["n_paths"] == 0 for i in intro)),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", default="", choices=["", "a1_boundary"])
    ap.add_argument("--eval", action="store_true")
    ap.add_argument("--model-tag", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--summary", required=True, help="final per-case json")
    ap.add_argument("--cves", default="")
    ap.add_argument("--cap-usd", type=float, default=10.0)
    ap.add_argument("--merge-into", default="",
                    help="after the run, replace these cases' rows in this existing summary "
                         "json (sequential rerun of a non-clean first verdict)")
    args = ap.parse_args()

    provider = (os.environ.get("REFLECT_PROVIDER") or "").strip().lower()
    if provider not in PRICES:
        sys.exit("set REFLECT_PROVIDER=anthropic|river")
    os.environ["DELTAPOV_PROMPT_MODE"] = "neutral"
    os.environ.setdefault("DELTAPOV_BATCH_ID", "ablation-L_cs_llm")
    httpx.Client = RecordingClient          # before make_caller builds its client

    from scripts import ablation as A
    from scripts.extra_runs_nov.providers import make_caller
    _install_hooks(A)
    A.PROMPT_MODE = "neutral"
    A.MODEL_TAG = args.model_tag
    cfg_map = dict(A.CONFIG)
    if args.set == "a1_boundary":
        from scripts.config.eval_config import A1_BOUNDARY
        cfg_map.update(A1_BOUNDARY)
        default = list(A1_BOUNDARY)
    elif args.eval:
        from scripts.config.eval_config import EVAL_CONFIG
        cfg_map.update(EVAL_CONFIG)
        default = list(EVAL_CONFIG)
    else:
        default = list(A.CONFIG)
    A.ABL = Path(args.out_dir)
    A.ABL.mkdir(parents=True, exist_ok=True)
    cves = [c.strip() for c in args.cves.split(",") if c.strip()] or default
    llm = make_caller(provider)
    price = PRICES[provider]
    model = os.environ.get("REFLECT_MODEL", "")

    out = Path(args.summary)
    rows, spent = [], 0.0
    for cve in cves:
        if spent >= args.cap_usd:
            print(f"[cap] ${spent:.4f} >= ${args.cap_usd} -- stopping before {cve}", flush=True)
            break
        c0, d0, i0, p0 = len(LLM_CALLS), len(DOCKER_RUNS), len(INTROSPECT), len(PROPOSE_ERR)
        t0 = time.monotonic()
        try:
            row = A.run_case(cve, cfg_map[cve], "L_cs_llm", 1, llm)
        except Exception as exc:
            row = {"cve": cve, "pkg": cfg_map.get(cve, {}).get("pkg", "?"), "eligible": True,
                   "success": False, "reason": f"driver_error: {exc}"[:200]}
        row["wall_s"] = round(time.monotonic() - t0, 2)
        row.update(_case_extras(A, cve, row, LLM_CALLS[c0:], DOCKER_RUNS[d0:],
                                INTROSPECT[i0:], PROPOSE_ERR[p0:], price))
        spent += row["usd"]
        rows.append(row)
        print(f"[case] {cve} success={row['success']} via={row['via']} reason={row.get('reason')} "
              f"refusal={row['refusal']} tok={row['tokens_in']}/{row['tokens_out']} "
              f"docker={row['docker_runs']} timeouts={row['docker_timeouts']} "
              f"wall={row['wall_s']}s spent=${spent:.4f}", flush=True)
        _write(out, args, provider, model, rows, spent, price)
    _write(out, args, provider, model, rows, spent, price)
    if args.merge_into:
        rows = _merge(Path(args.merge_into), rows)
        out = Path(args.merge_into)
        _write(out, args, provider, model, rows, None, price)
    print(f"[written] {out}  pass={sum(1 for r in rows if r.get('success'))}/{len(rows)} "
          f"spent=${spent:.4f}", flush=True)


def _merge(target: Path, rerun_rows: list[dict]) -> list[dict]:
    """Replace the rows of ``target`` whose first verdict was not clean (timeout /
    empty introspection) with the sequential rerun; the first attempt is kept under
    ``first_run`` so its cost stays counted and the replacement stays auditable."""
    old = json.loads(target.read_text(encoding="utf-8"))["rows"]
    new = {r["cve"]: r for r in rerun_rows}
    merged = []
    for r in old:
        if r["cve"] in new:
            m = dict(new[r["cve"]])
            m["rerun"] = True
            m["first_run"] = {k: r.get(k) for k in (
                "success", "reason", "via", "llm_invoked", "introspect_paths",
                "docker_timeouts", "tokens_in", "tokens_out", "usd")}
            merged.append(m)
        else:
            merged.append(r)
    return merged


def _write(out: Path, args, provider, model, rows, spent, price) -> None:
    import subprocess
    commit = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True,
                            text=True).stdout.strip()
    for r in rows:   # re-derive with the current rule (also for rows of an earlier run)
        r["via"] = _via(r, bool(r.get("llm_invoked")))
    firsts = [r["first_run"] for r in rows if r.get("first_run")]
    if spent is None:
        spent = sum(r.get("usd", 0) for r in rows) + sum(f.get("usd") or 0 for f in firsts)
    clean = [r for r in rows if not r.get("timeout_affected")]
    summary = {
        "layer": "L_cs_llm", "set": args.set, "model_tag": args.model_tag,
        "provider": provider, "model": model, "prompt_mode": "neutral",
        "temperature": (0 if provider == "river" else
                        "not sent (Anthropic API 2026-10-21 rejects temperature: 400)"),
        "seed": 8821345, "docker_timeout_s": 90, "code_commit": commit,
        "price_usd_per_1M": {"in": price[0], "out": price[1]},
        "n_cases": len(rows),
        "n_pass": sum(1 for r in rows if r.get("success")),
        "n_pass_via_llm": sum(1 for r in rows if r.get("via") in ("llm", "llm_reflect")),
        "n_pass_via_llm_dotpath": sum(1 for r in rows if r.get("via") == "llm"),
        "n_pass_via_llm_reflect": sum(1 for r in rows if r.get("via") == "llm_reflect"),
        "n_pass_via_sweep": sum(1 for r in rows if r.get("via") == "sweep"),
        "n_pass_via_default": sum(1 for r in rows if r.get("via") == "default"),
        "n_llm_invoked": sum(1 for r in rows if r.get("llm_invoked")),
        "n_refusal": sum(1 for r in rows if r.get("refusal")),
        "n_timeout_affected": len(rows) - len(clean),
        "n_clean_verdicts": len(clean),
        "n_rerun": len(firsts),
        "tokens_in": sum(r.get("tokens_in", 0) for r in rows)
                     + sum(f.get("tokens_in") or 0 for f in firsts),
        "tokens_out": sum(r.get("tokens_out", 0) for r in rows)
                      + sum(f.get("tokens_out") or 0 for f in firsts),
        "usd_estimate": round(spent, 5),
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"summary": summary, "rows": rows}, indent=2, default=str),
                   encoding="utf-8")


if __name__ == "__main__":
    main()
