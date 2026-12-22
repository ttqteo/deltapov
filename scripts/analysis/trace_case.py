"""trace_case.py — surface WHY one case fails.

The pipeline fails safe (container crash -> ``harness_error``; LLM error ->
``try/except`` -> ``tokens=[]``) to keep plumbing noise out of the metric. Good
for the number, bad for debugging: the aggregate log shows only the final
``reason_code``, never the real error. This tool un-swallows both layers for ONE
case. Read-only: never writes to results/ or touches the metric.

Usage:
    python -m scripts.analysis.trace_case <CVE|entry> [--llm]

What it dumps:
  1. image + base spec  (what actually runs)
  2. base-executor verdict: reason, reason_code, exit, timed_out, and the RAW
     container stdout_tail + stderr_tail -> surfaces harness/JS crashes the
     aggregate hides (e.g. a stale sandbox image missing fast-check ->
     MODULE_NOT_FOUND -> harness_error, not a real value-fail).
  3. --llm: calls the REAL model with THIS case's REFLECT prompt and prints the
     raw response OR the full exception -> surfaces the LLM errors (429 / API /
     refusal) the adjuster swallows to ``tokens=[]`` (0 calls, no trace anywhere).
"""
from __future__ import annotations

import json
import sys
import traceback


from scripts.ablation import CONFIG, load_sig, _image, _intro, CMDINJ_CWE  # noqa: E402
from deltapov.synthesis.pbt_execute import execute_spec  # noqa: E402
from deltapov.validator.docker_runner import DockerRunner  # noqa: E402
from deltapov.synthesis.strategies.command_inject import CommandInjectionStrategy  # noqa: E402
from deltapov.synthesis.strategies import DEFAULT_REGISTRY  # noqa: E402


def _strategy_for(sig):
    if str(sig.cwe) in CMDINJ_CWE:
        return CommandInjectionStrategy()
    return DEFAULT_REGISTRY.for_cwe(str(sig.cwe))


def _dump_verdict(v):
    ex = getattr(v, "extra", None) or {}
    print("  reason      :", getattr(v, "reason", None))
    print("  reason_code :", ex.get("reason_code"))
    print("  success     :", getattr(v, "success", None))
    print("  exit_code   :", getattr(v, "exit_code", None),
          "| timed_out:", getattr(v, "timed_out", None))
    print("  --- container STDOUT tail ---")
    print((getattr(v, "stdout_tail", "") or "").strip() or "  (empty)")
    print("  --- container STDERR tail ---")
    print((getattr(v, "stderr_tail", "") or "").strip() or "  (empty)")


def _reflect_prompt(sig, base):
    cur = list(base.get("metachar_domain") or base.get("domain") or [])
    if str(sig.cwe) in CMDINJ_CWE:
        from deltapov.synthesis.witness_repair import _CMDINJ_PROMPT
        mem = [{"round": 1, "reason_code": "no_witness_in_domain", "tried": cur}]
        return _CMDINJ_PROMPT.format(
            guard=" ".join(map(str, getattr(sig, "delta", []) or [])) or "(none recovered)",
            memory=json.dumps(mem, default=str)[:1200], current=json.dumps(cur), k=8)
    from deltapov.synthesis.llm_reflect import _DOMAIN_PROMPT  # type: ignore
    return _DOMAIN_PROMPT.format(current=json.dumps(cur), k=8)


def _trace_llm(sig, base):
    """ONE-SHOT model call (NO retry) with this case's REFLECT prompt, so the raw
    HTTP status/error shows immediately — the adjuster's try/except + _reflect_caller's
    8x backoff normally hide this (a 429 quota-exhaustion looks like tokens=[] / a slow
    hang). Mirrors the Gemini path the pipeline uses."""
    import os
    import httpx
    from deltapov.synthesis.llm_concretizer import load_dotenv
    load_dotenv()
    prompt = _reflect_prompt(sig, base)
    print("  prompt len  :", len(prompt))
    key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
    if not key:
        print("  (no GEMINI_API_KEY; pipeline would use OpenRouter — set the key to trace Gemini)")
        return
    model = os.environ.get("GEMINI_MODEL") or "gemini-2.5-flash"
    try:
        r = httpx.post(
            f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
            params={"key": key}, json={"contents": [{"parts": [{"text": prompt}]}]}, timeout=60)
        print(f"  HTTP {r.status_code}")
        j = r.json()
        if "candidates" in j:
            c = j["candidates"][0]
            txt = "".join(p.get("text", "") for p in c.get("content", {}).get("parts", []))
            print("  finishReason:", c.get("finishReason"), "| text[:300]:", repr(txt[:300]))
        else:  # error body (429 quota, 400 bad request, content filter, ...)
            print("  ERROR body:", json.dumps(j.get("error", j))[:400])
    except Exception:
        print("  request RAISED:")
        traceback.print_exc()


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    want_llm = "--llm" in sys.argv[1:]
    if not args:
        print("usage: python -m scripts.analysis.trace_case <CVE|entry> [--llm]",
              file=sys.stderr)
        return 2
    case = args[0]
    if case not in CONFIG:
        print(f"unknown case {case!r}; known e.g.: {', '.join(sorted(CONFIG)[:5])}...",
              file=sys.stderr)
        return 2

    cfg = CONFIG[case]
    sig = load_sig(case, cfg)
    strat = _strategy_for(sig)
    if strat is None or not hasattr(strat, "build_generator_spec"):
        print(f"no PBT strategy for {sig.cwe}; nothing to trace via base executor")
        return 1
    runner = DockerRunner(image=_image(cfg), timeout_seconds=90)
    base = strat.build_generator_spec(sig, introspection=_intro(cfg))

    print(f"== TRACE {case} ({cfg['pkg']}@{cfg['ver']}) cwe={sig.cwe} ==")
    print("image :", _image(cfg))
    print("spec.target:", base.get("target"))
    print("domain:", base.get("metachar_domain") or base.get("domain"))
    print("\n-- base executor (drift_check=True, authoritative oracle) --")
    v = execute_spec(sig, strat, base, runner=runner, version=cfg["ver"],
                     package=None, drift_check=True)
    _dump_verdict(v)

    if want_llm:
        print("\n-- LLM REFLECT probe (error un-swallowed) --")
        _trace_llm(sig, base)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
