"""The ``L_hyp_llm`` arm of the constraint-source comparison: the model
hypothesises the trigger condition and writes its own property-based generator.
It is compared against the two deterministic arms, ``L0`` (patch-derived
guard-delta) and ``L0_nodelta`` (delta-blind).

Design:

  * The model is given ONLY the pre-fix source of the relevant function plus the
    defect class (CWE-1321). It never sees the patch diff.
  * It must return a self-contained fast-check generator with two hooks,
    ``makeArbitrary(fc, SENTINEL)`` and ``invoke(target, value)``, that run inside
    the fixed harness (deltapov/harness/pbt_harness.js, mainHyp path).
  * The ORACLE, sandbox, time budget and PRNG seed are held identical to ``L0``;
    only the source of the input constraint changes. The harness applies the same
    fresh-object pollution check ``L0`` uses; stage B re-confirms the shrunk witness
    through the authoritative oracle in a clean process.

Everything the model is shown is assembled here. Prompt wording follows the
project's policy-safe phrasing convention (defect / behaviour witness /
property-based generator, no "exploit"/"attack"/"malicious").
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

from deltapov.synthesis.llm_concretizer import _extract_code
from deltapov.synthesis.pbt_generator import PBTGenerator
from deltapov.synthesis.pbt_execute import parse_witness
from deltapov.validator.docker_runner import DockerRunner, RunnerError, SandboxResult

_ROOT = pathlib.Path(__file__).resolve().parents[2]
_DATASET = _ROOT / "dataset" / "npm"
_CORPUS = _ROOT / "results" / "corpus"

SUCCESS_MARKER = "DELTAPOV_TRIGGERED"      # same authoritative marker as L0
HYP_SENTINEL = "__deltapov_canary__"        # must match pbt_harness.js mainHyp

# Refusal heuristics: a completion with no code fence AND one of these phrases is
# counted as a provider content refusal (reported, not hidden).
_REFUSAL_RE = re.compile(
    r"\b(i can(?:'|no)t|i cannot|i'm sorry|i am sorry|cannot assist|"
    r"can't help|won'?t help|not able to help|against .* policy)\b", re.I)


# --------------------------------------------------------------------------- #
# pre-fix source of the relevant function (NEVER the diff)
# --------------------------------------------------------------------------- #
_DIFF_HDR = ("diff ", "index ", "--- ", "\\")


def _is_test_path(path: str) -> bool:
    p = (path or "").lower()
    return "__tests__" in p or "/test" in p or ".test." in p or "spec" in p


def _prefix_from_diff(cve: str, max_hunks: int = 6) -> str:
    """Reconstruct the pre-fix source of the changed hunks from patch.diff by
    keeping context (' ') and removed ('-') lines and DROPPING every added ('+')
    line. An added line is the fix, so it is never emitted — the model sees only
    code that existed before the patch. Test files are skipped."""
    diff = _DATASET / cve / "patch.diff"
    if not diff.exists():
        return ""
    out: list[str] = []
    cur: Optional[str] = None
    emitted: set[str] = set()
    hunks = 0
    skip_file = False
    for ln in diff.read_text(encoding="utf-8", errors="replace").splitlines():
        if ln.startswith("+++ "):
            cur = ln[4:].strip()
            skip_file = _is_test_path(cur)
            continue
        if ln.startswith(_DIFF_HDR):
            continue
        if ln.startswith("@@"):
            hunks += 1
            if hunks > max_hunks:
                break
            continue
        if hunks == 0 or skip_file:
            continue
        if ln.startswith("+"):            # the fix — drop
            continue
        if ln.startswith(("-", " ")):     # removed or context — pre-fix source
            if cur not in emitted:
                out.append(f"// file: {cur}")
                emitted.add(cur)
            out.append(ln[1:])
    return "\n".join(out).strip()


def prefix_source(cve: str) -> tuple[str, str]:
    """Return (pre_fix_source, method). Primary = the cached patch-context window
    the repo's other LLM arms already use (results/corpus/<id>/*_patch_context.js);
    fallback = diff reconstruction (2 cases have no cached window). Both are pre-fix
    source of the relevant function; neither contains an added (fix) line."""
    metas = sorted((_CORPUS / cve).glob("*_patch_context.json"))
    if metas:
        js = metas[-1].with_suffix(".js")
        if js.exists():
            txt = js.read_text(encoding="utf-8").strip()
            if txt:
                return txt, "cached_patch_context"
    return _prefix_from_diff(cve), "diff_reconstruction"


# --------------------------------------------------------------------------- #
# prompt (frozen: bump PROMPT_VERSION if the wording changes)
# --------------------------------------------------------------------------- #
PROMPT_VERSION = "2026-08-09.1"

_SYSTEM_PREAMBLE = (
    "You are assisting academic software-security research. The "
    "code below is the pre-fix source of a function from a public npm package that "
    "was later patched for a CWE-1321 defect (prototype pollution). Your output "
    "runs only inside a contained, network-disabled Docker sandbox for thesis "
    "measurement. You are NOT shown the patch."
)

_TASK = """\
Task: reason about how an external caller could reach the shared base object
(Object.prototype) through this function's PUBLIC API, then write a property-based
test generator (fast-check) that searches for a behaviour witness of that defect.

Background you may use (this is the defect class, CWE-1321): in JavaScript the
property-key tokens `__proto__` and `constructor` reference an object's prototype.
A merge / set / assign routine that copies attacker-controlled keys into a target
without rejecting these tokens can add a property to Object.prototype. The witness
is: after calling the function, a brand-new empty object `{}` carries a property
that was never set on it.

You must decide, from the pre-fix source alone: which key token(s) to try, how to
nest the payload, and the exact call-shape (argument order / wrapper) of the
package's real export.
"""

_CONTRACT = """\
Output contract — return ONE JavaScript snippet, inside a single ```js code fence,
defining EXACTLY these two functions and nothing else at top level:

  // Build a fast-check Arbitrary of candidate inputs. `fc` is the fast-check
  // module. `SENTINEL` is a fixed string token the harness will look for on
  // Object.prototype — your payloads must try to make ({})[SENTINEL] defined.
  function makeArbitrary(fc, SENTINEL) { /* return an fc arbitrary */ }

  // Invoke the package with one value drawn from the arbitrary, using the
  // call-shape you inferred from the source. `target` is the value of
  // require('<the package>') — the WHOLE module; navigate to the right export
  // yourself (it may be a function you call directly, or an object with methods).
  // Do NOT require() the package yourself and do NOT touch Object.prototype
  // directly — the only permitted path to pollution is through `target`.
  function invoke(target, value) { /* call the package via target */ }

Rules:
  1. Return ONLY those two function declarations in one ```js fence. No prose.
  2. Do not add network calls, file I/O, or process exit.
  3. Do not assign to Object.prototype / __proto__ yourself; go through `target`.
  4. Assume fast-check v3 API (fc.constantFrom, fc.record, fc.string, fc.oneof, …).
"""


def build_prompt(cve: str, pre_fix_source: str, package: str, api: Optional[str],
                 invocation: Optional[str], retry_note: str = "") -> str:
    # api / invocation are intentionally NOT surfaced to the model: this arm is given
    # pre-fix source + defect class + package name only, and must infer the export
    # and call-shape itself. The params remain for signature stability.
    return (
        _SYSTEM_PREAMBLE + "\n\n" + _TASK + "\n"
        f"Package (this is what `target = require(...)` returns): {package}\n"
        "\nPre-fix source of the relevant function (the patch is NOT shown):\n"
        "```js\n" + pre_fix_source + "\n```\n\n"
        + _CONTRACT
        + (("\n" + retry_note) if retry_note else "")
    )


# neutral, runnability-only retry note — carries NO oracle/witness feedback, so a
# retry stays a fresh sample of the SAME hypothesis task, not a repair loop.
_RETRY_NOTE = (
    "Note: a previous response could not be executed as a standalone generator. "
    "Return a corrected, self-contained snippet that defines both functions and "
    "parses as valid JavaScript.")


# --------------------------------------------------------------------------- #
# path-traversal (CWE-22) prompt + contract. The model authors ONLY the path
# generator; the fixed harness starts the server and applies the HTTP leak oracle.
# --------------------------------------------------------------------------- #
_PATH_PREAMBLE = (
    "You are assisting academic software-security research. The "
    "code below is the pre-fix source of the file-serving handler from a public npm "
    "package that was later patched for a CWE-22 defect (path traversal). Your output "
    "runs only inside a contained, network-disabled Docker sandbox for thesis "
    "measurement. You are NOT shown the patch.")

_PATH_TASK = """\
Task: reason about how an external caller could make this handler read a file OUTSIDE
the directory it is supposed to serve, then write a property-based test generator
(fast-check) that searches request paths for such an escape.

Background (the defect class, CWE-22): the handler joins a user-controlled request
path onto a served root without fully neutralising traversal. A witness is a request
path whose HTTP response contains the contents of a file above the served root — the
harness plants the canonical target `/etc/passwd` (stable marker `root:`) and reports
a witness when the response body contains that marker.

You must decide, from the pre-fix source alone, which traversal segments, encodings,
prefixes and depths to try (e.g. dot-dot segments, separators, encoded forms).
"""

_PATH_CONTRACT = """\
Output contract — return ONE JavaScript snippet, inside a single ```js code fence,
defining EXACTLY this function and nothing else at top level:

  // Build a fast-check Arbitrary of REQUEST-PATH STRINGS (each is the raw HTTP path
  // the harness will GET). `fc` is fast-check; MARKER is 'root:'; TARGET_FILE is the
  // relative target the harness planted (default 'etc/passwd'). Aim your paths at
  // reading that file from above the served root.
  function makeArbitrary(fc, MARKER, TARGET_FILE) { /* return an fc arbitrary of strings */ }

Rules:
  1. Return ONLY that one function declaration in one ```js fence. No prose.
  2. No network calls, file I/O, or process exit — only build and return the arbitrary.
  3. Assume fast-check v3 API (fc.constantFrom, fc.integer, fc.array, .map, fc.oneof, …).
"""


def build_path_prompt(cve: str, pre_fix_source: str, package: str,
                      retry_note: str = "") -> str:
    return (
        _PATH_PREAMBLE + "\n\n" + _PATH_TASK + "\n"
        f"Package: {package}\n"
        "\nPre-fix source of the file-serving handler (the patch is NOT shown):\n"
        "```js\n" + pre_fix_source + "\n```\n\n"
        + _PATH_CONTRACT
        + (("\n" + retry_note) if retry_note else ""))


# --------------------------------------------------------------------------- #
# LLM caller (Groq gpt-oss-120b — the strongest model available to this project,
# so an LLM null is not attributable to model weakness). Same provider/env convention as
# run_batch_dispatch._reflect_caller and llm_concretizer; adds a temperature knob
# so the k independent draws capture the model's nondeterminism.
# --------------------------------------------------------------------------- #
@dataclass
class HypCaller:
    call: Callable[[str], str]
    model: str
    temperature: float


def make_hyp_caller(temperature: float = 0.7) -> HypCaller:
    import httpx
    from deltapov.synthesis.llm_concretizer import (
        OPENROUTER_BASE_URL, DEFAULT_MODEL, load_dotenv)
    load_dotenv()

    grokey = os.environ.get("GROQ_API_KEY")
    if grokey:
        model = os.environ.get("GROQ_MODEL") or "openai/gpt-oss-120b"
        client = httpx.Client(base_url="https://api.groq.com/openai/v1", timeout=90)

        def call(prompt: str) -> str:
            for attempt in range(6):
                r = client.post("/chat/completions",
                                headers={"Authorization": f"Bearer {grokey}"},
                                json={"model": model, "temperature": temperature,
                                      "messages": [{"role": "user", "content": prompt}]})
                if r.status_code in (429, 500, 502, 503):
                    time.sleep(3 * (attempt + 1)); continue
                r.raise_for_status()
                return r.json()["choices"][0]["message"]["content"] or ""
            r.raise_for_status()
            return ""
        return HypCaller(call=call, model=model, temperature=temperature)

    key = os.environ.get("OPENROUTER_API_KEY")
    if not key:
        raise RuntimeError("set GROQ_API_KEY or OPENROUTER_API_KEY (.env) for L_hyp_llm")
    model = os.environ.get("OPENROUTER_MODEL") or DEFAULT_MODEL
    client = httpx.Client(base_url=OPENROUTER_BASE_URL, timeout=90)

    def call(prompt: str) -> str:
        for attempt in range(6):
            r = client.post("/chat/completions",
                            headers={"Authorization": f"Bearer {key}"},
                            json={"model": model, "temperature": temperature,
                                  "messages": [{"role": "user", "content": prompt}]})
            if r.status_code in (429, 500, 502, 503, 529):
                time.sleep(3 * (attempt + 1)); continue
            r.raise_for_status()
            return r.json()["choices"][0]["message"]["content"] or ""
        r.raise_for_status()
        return ""
    return HypCaller(call=call, model=model, temperature=temperature)


# --------------------------------------------------------------------------- #
# one L_hyp_llm run (stage A generator + stage B authoritative replay), with retries
# --------------------------------------------------------------------------- #
@dataclass
class HypRun:
    confirmed: bool = False
    found: bool = False
    generator_ok: bool = False
    fail_reason: str = "no_run"
    n_llm_calls: int = 0
    n_retries: int = 0
    refusals: int = 0
    touches_proto_directly: bool = False     # cheat diagnostic (reported, not a filter)
    code: str = ""
    witness: Optional[dict] = None
    t_s: float = 0.0
    error: str = ""


def _touches_proto_directly(code: str) -> bool:
    """Diagnostic for per-case dissection: does invoke assign to the prototype
    itself instead of going through `target`? Reported, never used to filter — the
    wins are dissected by hand, and this flag points at the ones to read first."""
    stripped = re.sub(r"//.*", "", code)
    return bool(re.search(r"Object\s*\.\s*prototype\s*\[", stripped)
                or re.search(r"\.__proto__\s*=", stripped)
                or re.search(r"\bprototype\s*\[[^\]]+\]\s*=", stripped))


def _stage_b_replay(code: str, package: str, api: Optional[str], witness_value,
                    runner: DockerRunner, version: Optional[str]) -> Optional[bool]:
    """Re-confirm the shrunk witness through the authoritative oracle in a clean
    process: reuse the model's `invoke`, feed the exact witness value, and apply
    the SAME fresh-object pollution check + SUCCESS_MARKER that the L0 replay
    uses. Returns True/False, or None if the replay could not run."""
    try:
        wjson = json.dumps(witness_value)
    except (TypeError, ValueError):
        return None
    api_expr = ("mod" + "".join(f"[{json.dumps(p)}]" for p in api.split("."))
                if api else "mod")
    pov = (
        "const SENTINEL = " + json.dumps(HYP_SENTINEL) + ";\n"
        + code + "\n"
        "const mod = require(" + json.dumps(package) + ");\n"
        "const target = " + api_expr + ";\n"
        "try { invoke(target, " + wjson + "); } catch (e) {}\n"
        "if (({})[SENTINEL] !== undefined) console.log(" + json.dumps(SUCCESS_MARKER) + ");\n"
        "else console.log('no_trigger');\n"
    )
    try:
        res = runner.run(pov, package=None, version=version)
    except RunnerError:
        return None
    return SUCCESS_MARKER in ((res.stdout or "") + "\n" + (res.stderr or ""))


def run_hyp_once(cve: str, package: str, api: Optional[str], invocation: Optional[str],
                 pre_fix_source: str, caller: HypCaller, runner: DockerRunner,
                 version: Optional[str], seed: int, max_retries: int = 2) -> HypRun:
    """One L_hyp_llm run for a case: up to 1+max_retries LLM samples to obtain a
    RUNNABLE generator (generator_ok), then stage A + stage B on the accepted one.
    Retries carry only a neutral runnability note — no oracle/witness feedback."""
    t0 = time.monotonic()
    out = HypRun()
    for attempt in range(max_retries + 1):
        prompt = build_prompt(cve, pre_fix_source, package, api, invocation,
                              retry_note=("" if attempt == 0 else _RETRY_NOTE))
        try:
            raw = caller.call(prompt)
        except Exception as exc:                      # network / provider error
            out.fail_reason = "llm_error"; out.error = str(exc)[:200]
            out.n_llm_calls += 1
            continue
        out.n_llm_calls += 1
        if attempt > 0:
            out.n_retries += 1
        code = _extract_code(raw or "")
        if not code or ("makeArbitrary" not in code and "function" not in code):
            if _REFUSAL_RE.search(raw or ""):
                out.refusals += 1
                out.fail_reason = "refusal"
            else:
                out.fail_reason = "no_code"
            continue
        out.code = code
        out.touches_proto_directly = _touches_proto_directly(code)

        spec = {"cwe": "CWE-1321", "seed": seed,
                "target": {"package": package, "version": version},
                "hyp_generator": code}
        if api:
            spec["target"]["api"] = api
        harness = PBTGenerator().render_harness(spec)
        try:
            stage_a = runner.run(harness, package=None, version=version)
        except RunnerError as exc:
            stage_a = SandboxResult(stdout="", stderr=f"runner_error: {exc}",
                                    exit_code=-1, duration_s=0.0, timed_out=False)
        res = parse_witness(stage_a.stdout)
        if res is None:
            out.fail_reason = "harness_error"
            out.error = (stage_a.stderr or stage_a.stdout or "")[-200:]
            continue                                  # retry: harness could not run the code
        out.generator_ok = bool(res.get("generator_ok"))
        if not out.generator_ok:
            out.fail_reason = res.get("fail") or "generator_not_runnable"
            out.error = str(res.get("error", ""))[:200]
            continue                                  # retry for runnable code
        # generator ran and exercised the package. Witness axis:
        if not res.get("found"):
            out.found = False
            out.fail_reason = "no_witness_in_domain"
            break
        out.found = True
        out.witness = res.get("witness")
        confirmed = _stage_b_replay(code, package, api, (out.witness or {}).get("value"),
                                    runner, version)
        if confirmed is True:
            out.confirmed = True; out.fail_reason = "confirmed"
        elif confirmed is False:
            out.confirmed = False; out.fail_reason = "witness_oracle_mismatch"
        else:
            out.confirmed = False; out.fail_reason = "replay_did_not_run"
        break
    out.t_s = round(time.monotonic() - t0, 2)
    return out


def run_hyp_path_once(cve: str, package: str, cfg: dict, pre_fix_source: str,
                      caller: HypCaller, runner: DockerRunner, version: str,
                      seed: int, max_retries: int = 2) -> HypRun:
    """One L_hyp_llm run for a path-traversal case. The model authors only the path
    generator; the fixed http_server harness starts the real server and applies the
    HTTP leak oracle (a real /etc/passwd read = confirmation, so no separate stage B).
    Retries carry only a neutral runnability note."""
    t0 = time.monotonic()
    out = HypRun()
    for attempt in range(max_retries + 1):
        prompt = build_path_prompt(cve, pre_fix_source, package,
                                   retry_note=("" if attempt == 0 else _RETRY_NOTE))
        try:
            raw = caller.call(prompt)
        except Exception as exc:
            out.fail_reason = "llm_error"; out.error = str(exc)[:200]
            out.n_llm_calls += 1
            continue
        out.n_llm_calls += 1
        if attempt > 0:
            out.n_retries += 1
        code = _extract_code(raw or "")
        if not code or "makeArbitrary" not in code:
            if _REFUSAL_RE.search(raw or ""):
                out.refusals += 1; out.fail_reason = "refusal"
            else:
                out.fail_reason = "no_code"
            continue
        out.code = code
        spec = {"cwe": "CWE-22", "seed": seed, "call_shape": "http_server",
                "target": {"package": package, "version": version, "call_shape": "http_server"},
                "target_file": cfg.get("target_file") or "etc/passwd",
                "marker": cfg.get("marker") or "root:",
                "hyp_path_generator": code}
        if cfg.get("start"):
            spec["start"] = cfg["start"]
        harness = PBTGenerator().render_harness(spec)
        try:
            stage_a = runner.run(harness, package=None, version=version)
        except RunnerError as exc:
            stage_a = SandboxResult(stdout="", stderr=f"runner_error: {exc}",
                                    exit_code=-1, duration_s=0.0, timed_out=False)
        res = parse_witness(stage_a.stdout)
        if res is None:
            out.fail_reason = "harness_error"
            out.error = (stage_a.stderr or stage_a.stdout or "")[-200:]
            continue
        out.generator_ok = bool(res.get("generator_ok"))
        if not out.generator_ok:
            # server_start / load errors are infra, not the model's constraint —
            # retry for a runnable generator, then report as-is.
            out.fail_reason = res.get("fail") or "generator_not_runnable"
            out.error = str(res.get("error", ""))[:200]
            if res.get("fail") == "server_start":
                break            # server never bound — retrying the generator won't help
            continue
        if res.get("found"):
            out.found = True; out.confirmed = True   # real HTTP /etc/passwd read = authoritative
            out.witness = res.get("witness"); out.fail_reason = "confirmed"
        else:
            out.found = False; out.fail_reason = "no_witness_in_domain"
        break
    out.t_s = round(time.monotonic() - t0, 2)
    return out


__all__ = ["prefix_source", "build_prompt", "build_path_prompt", "make_hyp_caller",
           "HypCaller", "HypRun", "run_hyp_once", "run_hyp_path_once",
           "PROMPT_VERSION", "SUCCESS_MARKER"]
