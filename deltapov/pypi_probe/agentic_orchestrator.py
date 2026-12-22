"""Agentic orchestrator for the PyPI synthesis pipeline (realizes the "LLM agent
calls tools" setting), and its ABLATION control (a deterministic script
that calls the same tools in a fixed order).

This measures what the agent layer adds: if the agent-driven run and the
script-driven run reach the same verdict, choosing the order of the tool calls did
not matter on that case.

The four phases of `pypi_pipeline` are exposed as tools the LLM may call:
  plan_extract_delta -> implement_build_generator -> execute_in_sandbox -> reflect_verdict
The LLM decides the call sequence; the script hard-codes it. Same tools, same oracle.

Modes:
  --mode script        deterministic fixed order (ablation control = current pipeline)
  --mode agent         a real LLM (OpenRouter, model from .env) drives via tool-calls
  --mode agent --mock  a deterministic stub "LLM" drives (proves the loop, no API call)

Prompts are policy-safe (academic framing; no exploit/PoV literals sent to the API).
"""
import json
import os
import sys
from pathlib import Path

from deltapov.pypi_probe import pypi_pipeline as P  # reuse PLAN/IMPLEMENT/EXECUTE phases

try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parents[2] / ".env")
except Exception:
    pass

# --------------------------------------------------------------------------- #
# Tools: thin wrappers over the existing pipeline phases. Each returns a small
# JSON-serializable dict so it can flow through an LLM tool-call round-trip.
# --------------------------------------------------------------------------- #
_STATE = {}  # carries adv/alphabet/witness/outputs between tool calls


def plan_extract_delta(cve: str) -> dict:
    """PLAN: parse the patch, extract the guard-delta alphabet for the defect class."""
    entry = P.DATASET / cve
    adv, alphabet = P.plan(entry)
    _STATE["adv"] = adv
    _STATE["alphabet"] = alphabet
    return {"package": adv["package"], "vuln_type": adv["vuln_type"],
            "vulnerable_version": adv["version"], "fixed_version": adv["fixed_version"],
            "alphabet_size": len(alphabet)}


def implement_build_generator() -> dict:
    """IMPLEMENT: render the property-based witness program from the alphabet."""
    witness, sentinel = P.implement(_STATE["adv"], _STATE["alphabet"])
    _STATE["witness"] = witness
    return {"witness_lines": len(witness.splitlines()), "marker": sentinel}


def execute_in_sandbox(version_role: str) -> dict:
    """EXECUTE: run the witness in a Docker sandbox against one version.
    version_role is "vulnerable" or "patched"."""
    adv = _STATE["adv"]
    version = adv["version"] if version_role == "vulnerable" else adv["fixed_version"]
    verdict, witline = P.execute(adv["package"], version, _STATE["witness"], version_role)
    _STATE.setdefault("runs", {})[version_role] = verdict
    return {"role": version_role, "version": version, "result": verdict}


def reflect_verdict() -> dict:
    """REFLECT: combine the two sandbox runs into a patch-differential verdict."""
    runs = _STATE.get("runs", {})
    triggers = runs.get("vulnerable") == "SUCCESS"
    blocked = runs.get("patched") != "SUCCESS"
    return {"witness_triggers_on_vulnerable": triggers, "blocked_on_patched": blocked,
            "differential_confirmed": triggers and blocked}


TOOLS = {
    "plan_extract_delta": plan_extract_delta,
    "implement_build_generator": implement_build_generator,
    "execute_in_sandbox": execute_in_sandbox,
    "reflect_verdict": reflect_verdict,
}

# OpenAI/OpenRouter tool schemas
TOOL_SCHEMAS = [
    {"type": "function", "function": {"name": "plan_extract_delta",
        "description": "Parse the patch for a defect advisory and extract the guard-delta token alphabet for its class. Call first.",
        "parameters": {"type": "object", "properties": {"cve": {"type": "string"}}, "required": ["cve"]}}},
    {"type": "function", "function": {"name": "implement_build_generator",
        "description": "Render the property-based witness program from the extracted alphabet. Call after plan.",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {"name": "execute_in_sandbox",
        "description": "Run the witness in a Docker sandbox against one version. Run it for BOTH 'vulnerable' and 'patched' to establish the differential.",
        "parameters": {"type": "object", "properties": {"version_role": {"type": "string", "enum": ["vulnerable", "patched"]}}, "required": ["version_role"]}}},
    {"type": "function", "function": {"name": "reflect_verdict",
        "description": "Combine the two sandbox runs into a final patch-differential verdict. Call last.",
        "parameters": {"type": "object", "properties": {}}}},
]

SYSTEM = ("You orchestrate a four-phase program-analysis pipeline by calling tools. "
          "Goal: for the given advisory, plan (extract the guard-delta), implement the "
          "witness, execute it in the sandbox against BOTH the vulnerable and the patched "
          "version, then reflect to a differential verdict. Call tools; do not write code.")


# --------------------------------------------------------------------------- #
# Agent loop (real LLM via OpenRouter tool-calling)
# --------------------------------------------------------------------------- #
def _llm_config():
    """Provider-agnostic. Prefer Groq if a key is present (OpenAI-compatible endpoint
    with function-calling; gpt-oss-120b is the paper's model), then Google AI Studio
    (Gemini), then OpenRouter."""
    gq = os.environ.get("GROQ_API_KEY")
    if gq:
        return ("https://api.groq.com/openai/v1/chat/completions", gq,
                os.environ.get("GROQ_MODEL", "openai/gpt-oss-120b"))
    g = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
    if g:
        return ("https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
                g, os.environ.get("LLM_MODEL", "gemini-2.5-flash"))
    key = os.environ.get("OPENROUTER_API_KEY")
    if not key:
        raise RuntimeError("set GEMINI_API_KEY (or OPENROUTER_API_KEY) in deltapov/.env")
    return ("https://openrouter.ai/api/v1/chat/completions", key,
            os.environ.get("OPENROUTER_MODEL", "openai/gpt-4o-mini").split("#")[0].strip())


def _openrouter_chat(messages, tools, _tries=6):
    import time
    import httpx
    url, key, model = _llm_config()
    last = None
    for attempt in range(_tries):
        r = httpx.post(url,
                       headers={"Authorization": f"Bearer {key}"},
                       json={"model": model, "messages": messages, "tools": tools,
                             "tool_choice": "auto", "temperature": 0}, timeout=120)
        if r.status_code in (429, 500, 502, 503, 529):  # rate-limit / transient server: back off
            time.sleep(3 * (attempt + 1)); continue
        r.raise_for_status()
        body = r.json()
        if "choices" in body:
            return body["choices"][0]["message"]
        last = body                                    # 200 with error payload: retry
        time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"no choices after {_tries} tries: {str(last)[:160]}")


class _MockLLM:
    """Deterministic stub: emits the obvious tool sequence. Exercises the agent
    loop with no API call."""
    def __init__(self, cve):
        self.cve = cve
        self.plan = [("plan_extract_delta", {"cve": cve}),
                     ("implement_build_generator", {}),
                     ("execute_in_sandbox", {"version_role": "vulnerable"}),
                     ("execute_in_sandbox", {"version_role": "patched"}),
                     ("reflect_verdict", {})]
        self.i = 0

    def __call__(self, messages, tools):
        if self.i >= len(self.plan):
            return {"role": "assistant", "content": "done", "tool_calls": None}
        name, args = self.plan[self.i]; self.i += 1
        return {"role": "assistant", "content": None,
                "tool_calls": [{"id": f"c{self.i}", "type": "function",
                                "function": {"name": name, "arguments": json.dumps(args)}}]}


def run_agent(cve, mock=False):
    driver = _MockLLM(cve) if mock else _openrouter_chat
    messages = [{"role": "system", "content": SYSTEM},
                {"role": "user", "content": f"Advisory id: {cve}. Orchestrate the pipeline."}]
    calls = []
    for _ in range(10):
        msg = driver(messages, TOOL_SCHEMAS) if mock else _openrouter_chat(messages, TOOL_SCHEMAS)
        tcs = msg.get("tool_calls")
        messages.append({"role": "assistant", "content": msg.get("content"), "tool_calls": tcs})
        if not tcs:
            break
        for tc in tcs:
            name = tc["function"]["name"]
            args = json.loads(tc["function"]["arguments"] or "{}")
            args.pop("cve", None) if name != "plan_extract_delta" else None
            result = TOOLS[name](**args)
            calls.append(name)
            messages.append({"role": "tool", "tool_call_id": tc["id"],
                             "name": name, "content": json.dumps(result)})
    return calls, reflect_verdict()


def run_script(cve):
    """Ablation control: same tools, fixed deterministic order, zero LLM."""
    plan_extract_delta(cve)
    implement_build_generator()
    execute_in_sandbox("vulnerable")
    execute_in_sandbox("patched")
    return ["plan", "implement", "execute(vuln)", "execute(patched)", "reflect"], reflect_verdict()


if __name__ == "__main__":
    cve = next((a for a in sys.argv[1:] if a.startswith("CVE")), "CVE-2023-26145")
    mode = "agent" if "--mode" in sys.argv and sys.argv[sys.argv.index("--mode") + 1] == "agent" else "script"
    mock = "--mock" in sys.argv
    print(f"=== mode={mode}{' (mock LLM)' if mock else ''}  cve={cve} ===")
    _STATE.clear()
    if mode == "agent":
        calls, verdict = run_agent(cve, mock=mock)
        print("agent tool-call sequence:", " -> ".join(calls))
    else:
        calls, verdict = run_script(cve)
        print("script fixed sequence   :", " -> ".join(calls))
    print("verdict:", json.dumps(verdict))
    print("PoV CONFIRMED" if verdict["differential_confirmed"] else "INCONCLUSIVE")
