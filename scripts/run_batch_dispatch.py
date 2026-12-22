"""Unified dispatched batch — the WHOLE tool in one pass.

For each CVE: load its cached ``taint_signature.json`` (skip Joern), then run
``orchestrator.run_one(backend="auto", reflect_callshape=True, ...)`` so a single
entry point routes by vulnerability class:
  - structural (prototype pollution, path traversal) -> PBT generator; on a server-start miss the
    REFLECT call-shape arm adapts (rule or llm) and re-runs; if still no witness,
    falls through to Z3+LLM.
  - transformational (command injection) -> Z3 + LLM concretization.
Same EXECUTE/oracle for both. One history row per CVE, backend-tagged.

This is the runnable form of the dispatched tool: no per-CWE driver, no Joern
re-run (cached sigs), reflect + fallback live.

Env:
  DELTAPOV_REFLECTOR=rule|llm   (default rule; llm uses OPENROUTER_MODEL from .env)
  DELTAPOV_BATCH_CVES=all|<comma-list>   (default: a representative subset)
  DELTAPOV_BATCH_ID=...

Per-package sandbox images must be pre-built (Dockerfile.sandbox).
Usage:  python -m scripts.run_batch_dispatch
"""
from __future__ import annotations

import csv
import json
import os
import sys
from pathlib import Path

from deltapov.dte.taint_signature import TaintSignature
from deltapov.observability.recorder import RunRecorder
from deltapov.orchestrator import run_one
from deltapov.validator.docker_runner import DockerRunner
from scripts._paths import ROOT

PILOT = ROOT / "results/corpus"
INDEX_CSV = ROOT / "dataset" / "npm" / "index.csv"


def load_config(csv_path: Path = INDEX_CSV) -> dict:
    """Build the CVE -> package-facts CONFIG from the dataset manifest CSV.

    ``dataset/npm/index.csv`` is the single source of truth: rows flagged
    ``in_config=yes`` are the pilot set, and their ``package``/``version`` are the
    pipeline PINS (the versions the built sandbox images + cached signatures
    match — advisory-canonical metadata lives in each entry's advisory.json).
    ``api``/``call_shape``/``invocation`` are the call-shape glue the strategy +
    harness read. An empty cell means the key is absent (not ``""``)."""
    config: dict = {}
    with open(csv_path, encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            if (row.get("in_config") or "").strip() != "yes":
                continue
            entry = {"pkg": row["package"].strip(), "ver": row["version"].strip()}
            for key in ("api", "call_shape", "invocation"):
                val = (row.get(key) or "").strip()
                if val:
                    entry[key] = val
            config[row["entry"]] = entry
    return config


# CVE -> package facts, derived from the dataset manifest (dataset/npm/index.csv).
# Rows with in_config=yes = the 28-entry pilot; package/version are pipeline pins
# (match the built sandbox image); api/call_shape/invocation feed introspection.
# tests/test_config_loader.py compares it with tests/fixtures_config_baseline.json,
# so a CSV edit cannot change it unnoticed.
CONFIG = load_config()

# Representative subset: hits every route (PBT / REFLECT-rule / REFLECT-llm / Z3-fallback / CmdInj-Z3).
DEFAULT_SUBSET = ["CVE-2019-10744", "CVE-2017-16029", "CVE-2017-16083",
                  "CVE-2018-3733", "CVE-2018-3715", "CVE-2014-9682"]


def load_patch_context(cve_id: str) -> dict | None:
    """Recover the cached patch_context from a prior (Joern) run so the cached
    Z3+LLM path has the SAME source-snippet context as a full run — without re-running
    Joern. The snippet TEXT lives in ``*_patch_context.js``, its metadata in the
    sibling ``.json``. Extraction is pure (pre-tree + diff), so this is faithful,
    not a re-derivation. Returns None when no cached context exists."""
    d = PILOT / cve_id
    metas = sorted(d.glob("*_patch_context.json"))
    if not metas:
        return None
    meta = json.loads(metas[-1].read_text(encoding="utf-8"))
    js = metas[-1].with_suffix(".js")
    if not js.exists():
        return None
    meta["snippet"] = js.read_text(encoding="utf-8")
    return meta


def _read_sig_dict(cve_id: str) -> dict:
    """Signature dict for a case. The pilot (28) wrote a flat taint_signature.json;
    backfilled main-eval/census cases write NN_dte.json with the same payload nested
    under 'signature'. Accept both (mirrors ablation._read_sig_json) so the full
    census (pilot + eval) loads through one driver."""
    flat = PILOT / cve_id / "taint_signature.json"
    if flat.exists():
        return json.loads(flat.read_text(encoding="utf-8"))
    for f in sorted((PILOT / cve_id).glob("*_dte.json"), reverse=True):
        if "timing" in f.name:
            continue
        j = json.loads(f.read_text(encoding="utf-8"))
        sig = j.get("signature")
        if sig and "sigma" in sig:
            return sig
    raise FileNotFoundError(f"no taint_signature.json / *_dte.json for {cve_id}")


def load_sig(cve_id: str, cfg: dict) -> TaintSignature:
    d = _read_sig_dict(cve_id)
    return TaintSignature(
        cve_id="disp_" + cve_id, cwe=d["cwe"], package=cfg["pkg"],
        sigma=d.get("sigma", []), pi=d.get("pi", []),
        delta=d.get("delta", []), not_san=d.get("not_san", []),
        function_hints=d.get("function_hints", []),
        patch_functions=d.get("patch_functions", []),
        diagnostics=d.get("diagnostics", {}),
    )


def _reflect_caller():
    """callable(prompt)->text for the REFLECT llm arm. Provider preference:
    Groq (GROQ_API_KEY) -> Gemini (GEMINI_API_KEY) -> OpenRouter (OPENROUTER_API_KEY),
    all from .env. Retries on 429/5xx with backoff so a rate-limited free tier does
    not silently drop a case to a misclassified verdict (the L_cs_llm 429 artifact).
    NOTE: Gemini free tier is tiny (~20 req/day) and 429s after one arm; Groq is the
    generous default and hosts gpt-oss-120b (strongest -> an LLM null is not
    model-weakness). Pin GROQ_MODEL + date for final numbers."""
    import time
    import httpx
    from deltapov.synthesis.llm_concretizer import OPENROUTER_BASE_URL, DEFAULT_MODEL, load_dotenv
    load_dotenv()

    grokey = os.environ.get("GROQ_API_KEY")
    if grokey:
        gmodel = os.environ.get("GROQ_MODEL") or "openai/gpt-oss-120b"
        client = httpx.Client(base_url="https://api.groq.com/openai/v1", timeout=60)
        throttle = float(os.environ.get("LLM_THROTTLE_S", "0"))

        def call(prompt: str) -> str:
            for attempt in range(6):
                if throttle:
                    time.sleep(throttle)
                r = client.post("/chat/completions",
                                headers={"Authorization": f"Bearer {grokey}"},
                                json={"model": gmodel, "temperature": 0,
                                      "messages": [{"role": "user", "content": prompt}]})
                if r.status_code in (429, 500, 502, 503):
                    time.sleep(3 * (attempt + 1)); continue
                r.raise_for_status()
                return r.json()["choices"][0]["message"]["content"]
            r.raise_for_status()
            return ""
        return call

    gkey = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
    if gkey:
        gmodel = os.environ.get("GEMINI_MODEL") or "gemini-2.5-flash"
        client = httpx.Client(base_url="https://generativelanguage.googleapis.com/v1beta",
                              timeout=60)

        throttle = float(os.environ.get("LLM_THROTTLE_S", "4"))

        def call(prompt: str) -> str:
            for attempt in range(8):
                time.sleep(throttle)  # stay under the free-tier per-minute RPM
                r = client.post(f"/models/{gmodel}:generateContent", params={"key": gkey},
                                json={"contents": [{"parts": [{"text": prompt}]}],
                                      "generationConfig": {"temperature": 0}})
                if r.status_code in (429, 500, 503):
                    time.sleep(10 * (attempt + 1)); continue
                r.raise_for_status()
                cands = r.json().get("candidates", [])
                return cands[0]["content"]["parts"][0]["text"] if cands else ""
            r.raise_for_status()
            return ""
        return call

    key = os.environ.get("OPENROUTER_API_KEY")
    if not key:
        raise RuntimeError("set GEMINI_API_KEY or OPENROUTER_API_KEY (.env) for reflector=llm")
    client = httpx.Client(base_url=OPENROUTER_BASE_URL, timeout=60)
    model = os.environ.get("OPENROUTER_MODEL") or DEFAULT_MODEL

    def call(prompt: str) -> str:
        for attempt in range(6):
            r = client.post("/chat/completions", headers={"Authorization": f"Bearer {key}"},
                            json={"model": model, "temperature": 0,
                                  "messages": [{"role": "user", "content": prompt}]})
            if r.status_code in (429, 500, 502, 503, 529):
                time.sleep(3 * (attempt + 1)); continue
            r.raise_for_status()
            return r.json()["choices"][0]["message"]["content"]
        r.raise_for_status()
        return ""
    return call


def _z3_llm():
    """LLMConcretizer for the Z3/CmdInj (full-trigger) path (None if no key).
    Prefers Groq gpt-oss-120b (strong, generous free tier, fast LPU) so a residual
    fail is not attributable to model weakness -- matches the REFLECT arm's 120b.
    Falls back to the OPENROUTER_MODEL (weaker free id) if no Groq key."""
    import httpx
    from deltapov.synthesis.llm_concretizer import LLMConcretizer, load_dotenv
    load_dotenv()
    grokey = os.environ.get("GROQ_API_KEY")
    if grokey:
        gmodel = os.environ.get("GROQ_MODEL") or "openai/gpt-oss-120b"
        client = httpx.Client(base_url="https://api.groq.com/openai/v1", timeout=90)
        try:
            return LLMConcretizer(api_key=grokey, model=gmodel, client=client, timeout=90)
        except Exception as exc:
            print(f"[batch] Groq Z3 concretizer disabled ({exc}); trying OpenRouter", file=sys.stderr)
    if not os.environ.get("OPENROUTER_API_KEY"):
        print("[batch] Z3 LLMConcretizer disabled: no GROQ/OPENROUTER key", file=sys.stderr)
        return None
    model = os.environ.get("OPENROUTER_MODEL")
    try:
        return LLMConcretizer(model=model) if model else LLMConcretizer()
    except Exception as exc:
        print(f"[batch] Z3 LLMConcretizer disabled: {exc}", file=sys.stderr)
        return None


def main() -> None:
    os.environ.setdefault("DELTAPOV_BATCH_ID", "batch-dispatch")
    reflector = os.environ.get("DELTAPOV_REFLECTOR", "rule")
    sel = os.environ.get("DELTAPOV_BATCH_CVES", "")
    # DELTAPOV_INCLUDE_EVAL=1 folds the main-eval census (EVAL_CONFIG) into the
    # pilot CONFIG, so BATCH_CVES=all runs the FULL registered census (pilot 28 +
    # eval) through the real 4-phase pipeline (backend=auto), not just the pilot.
    cfg_map = dict(CONFIG)
    if os.environ.get("DELTAPOV_INCLUDE_EVAL") in ("1", "true", "yes"):
        from scripts.config.eval_config import EVAL_CONFIG
        cfg_map.update(EVAL_CONFIG)
    # DELTAPOV_INCLUDE_GAP=1 also folds the un-registered census gap (CENSUS_GAP),
    # so BATCH_CVES=all runs the full 107 in ONE pass. Gap sigs must be pre-materialized
    # (run_gap_dispatch once); a gap case with no sig ERRs and is skipped. The ablation
    # is unaffected (it never reads CENSUS_GAP), so the paper numbers stay on the
    # verified set.
    if os.environ.get("DELTAPOV_INCLUDE_GAP") in ("1", "true", "yes"):
        from scripts.config.eval_config import CENSUS_GAP
        cfg_map.update(CENSUS_GAP)
    cves = (list(cfg_map) if sel == "all"
            else [c.strip() for c in sel.split(",") if c.strip()] if sel
            else DEFAULT_SUBSET)

    reflect_llm = _reflect_caller() if reflector == "llm" else None
    z3_llm = _z3_llm()

    rows = []
    for i, cve_id in enumerate(cves, 1):
        cfg = cfg_map[cve_id]
        tag = cfg["pkg"].replace("@", "").replace("/", "-")
        image = f"deltapov-sandbox:{tag}-{cfg['ver']}"
        cid = "disp_" + cve_id
        intro = {"version": cfg["ver"]}
        for k in ("api", "call_shape", "invocation", "start", "path_prefix",
                  "dotpath_arg_order"):
            if cfg.get(k):
                intro[k] = cfg[k]
        rec = RunRecorder(cve_id=cid, artifacts_dir=PILOT / cid,
                          history_path=PILOT / "history.jsonl")
        # Carry the cached patch_context into the minimal advisory so the Z3+LLM
        # (transformational) path gets the same source snippet as in a full run,
        # without re-running Joern.
        adv = {"cve_id": "disp_" + cve_id, "package": cfg["pkg"],
               "vuln_type": cfg.get("call_shape", "")}
        pctx = load_patch_context(cve_id)
        if pctx:
            adv["patch_context"] = pctx
        try:
            v = run_one(
                PILOT / cve_id,                  # label only (signature= skips Joern/advisory read)
                signature=load_sig(cve_id, cfg),
                advisory_override=adv,
                backend="auto",
                reflect_callshape=True, reflector=reflector, llm=reflect_llm,
                llm_concretizer=z3_llm,
                sandbox_runner=DockerRunner(image=image, timeout_seconds=90),
                sandbox_package=None,
                package_introspection=intro,
                llm_n_samples=int(os.environ.get("DELTAPOV_LLM_N_SAMPLES") or "1"),
                recorder=rec,
            )
            via = v.extra.get("dispatched_via") or v.extra.get("backend") or "?"
            rows.append((cve_id, cfg["pkg"], v.cwe, v.success,
                         via, v.extra.get("reason_code") or v.failure_class))
            print(f"[{i}/{len(cves)}] {cve_id:22} {cfg['pkg']:20} "
                  f"success={v.success} via={via}", flush=True)
        except Exception as exc:
            rows.append((cve_id, cfg["pkg"], cfg.get("cwe", "?"), False, "ERR", str(exc)[:40]))
            print(f"[{i}/{len(cves)}] {cve_id:22} {cfg['pkg']:20} ERR {str(exc)[:50]}", flush=True)

    print("\n%-22s %-18s %-9s %-8s %-13s %s" %
          ("CVE", "package", "cwe", "success", "via", "reason"))
    print("-" * 95)
    for cve, pkg, cwe, ok, via, reason in rows:
        print("%-22s %-18s %-9s %-8s %-13s %s" % (cve, pkg, cwe, ok, via, reason))
    print("\nconfirmed %d/%d (dispatched: PBT-first + REFLECT + Z3-fallback)"
          % (sum(1 for r in rows if r[3]), len(rows)))


if __name__ == "__main__":
    main()
