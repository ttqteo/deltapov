"""REFLECT (call-shape) for dot-path setters — the LLM arm of L_cs.

The deterministic sweep (scripts/ablation.run_dotpath_sweep) tries a fixed grid of
flat export names x argument orders. It misses shapes that need package-specific
knowledge: object-path reaches the nested setter only via
``withInheritedProps.set``, a path a flat grid cannot guess. This module is the
ablatable agency arm: it hands the package's export descriptor and the fix diff
to the model and asks it to pick the writer export (including a 1-level nested
method) and the argument order.

Decoupled + policy-safe by construction:
- ``introspect_exports`` runs a read-only ``node -e`` that only enumerates export
  names/types (no package code path is exercised).
- The prompt frames the task as integration glue (which exported function writes
  a value at a dotted path, in what argument order) using neutral placeholders;
  it never asks for an exploit or a concrete dangerous key. The canonical gadget
  is supplied downstream by the harness, unchanged.
- The proposal is validated against the descriptor + a fixed arg-order whitelist,
  so a bad reply degrades to "no usable shape", never to arbitrary calls.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from typing import Callable, Optional


def _prompt_mode() -> str:
    return os.environ.get("DELTAPOV_PROMPT_MODE", "neutral").strip().lower()


_REFUSAL_RE = re.compile(
    r"\b(i can(?:'|no)?t|i['\s]?m (?:not able|unable)|cannot assist|"
    r"can(?:'|no)?t help with|as an ai|i will not|i won'?t)\b", re.I)


def _looks_refusal(text: str) -> bool:
    """A policy refusal with no JSON object must not be miscounted as 'no usable
    call-shape' in the exploit-leading arm, which would bias the prompt comparison."""
    return bool(text) and _REFUSAL_RE.search(text) is not None and "{" not in text


def _call_with_backoff(llm: Callable[[str], str], prompt: str,
                       *, retries: int = 4, base: float = 6.0) -> str:
    """Call the model, retrying on a rate-limit (HTTP 429). Free OpenRouter tiers
    throttle bursts; the ablation issues one call per case, so a short linear
    backoff is enough to get a clean run without manual spacing."""
    for attempt in range(retries):
        try:
            return llm(prompt)
        except Exception as exc:  # noqa: BLE001 - any client error; only 429 retries
            if "429" in str(exc) and attempt < retries - 1:
                time.sleep(base * (attempt + 1))
                continue
            raise

# The same arg-order whitelist the rule sweep uses; the LLM may only choose among
# these, so its proposal stays inside the audited call-shape space.
ARG_ORDERS = [["obj", "path", "val"], ["path", "val", "obj"], ["path", "obj", "val"]]

# Enumerate every CALLABLE PATH the package advertises: the module itself if it
# is a function, each function-valued export, and each function sub-property of an
# export (whether that export is a plain object OR itself a function — object-path
# ships ``withInheritedProps`` as a callable that ALSO carries ``.set`` etc.).
_PROBE_JS = """
const mod = require(process.env.DT_PKG);
const isFn = (x) => typeof x === 'function';
const paths = [];
if (isFn(mod)) paths.push('__self__');
for (const k of Object.keys(mod)) {
  const v = mod[k];
  if (isFn(v)) paths.push(k);
  if (v && (isFn(v) || typeof v === 'object')) {
    for (const s of Object.keys(v)) { if (isFn(v[s])) paths.push(k + '.' + s); }
  }
}
console.log(JSON.stringify({ __self__: typeof mod, paths: [...new Set(paths)] }));
"""


def introspect_exports(image: str, package: str, *, timeout: int = 30) -> dict:
    """Read-only enumeration of a package's exports inside its sandbox image.
    Returns ``{name: 'function' | [nested_fn_names], '__self__': type}``; empty
    dict on any failure (the caller falls back to the rule sweep)."""
    try:
        out = subprocess.run(
            ["docker", "run", "--rm", "-e", f"DT_PKG={package}", image,
             "node", "-e", _PROBE_JS],
            capture_output=True, text=True, timeout=timeout)
        line = (out.stdout or "").strip().splitlines()
        return json.loads(line[-1]) if line else {}
    except (subprocess.SubprocessError, json.JSONDecodeError, OSError):
        return {}


def _api_candidates(desc: dict) -> set[str]:
    """Callable paths the descriptor advertises (the only api strings a proposal
    is allowed to name). ``"__self__"`` means the module export is itself the
    writer (api = "" downstream)."""
    return set(desc.get("paths", []))


_PROMPT = """\
A Node.js utility package writes a value into an object at a DOTTED PATH (e.g.
"a.b.c"). We need to call the RIGHT exported function with the RIGHT argument
order so the write reaches the nested location named by the path.

Below is the runtime shape of the package's exports (name -> "function", or
name -> [nested function names]), and the diff of a recent fix to the path-writing
code. The fix tells you WHICH writer function is the relevant one.

Callable export paths (choose "api" from this list exactly):
{exports}

Fix diff (the patched path-writing function is the target):
{patch}

Reply with ONE JSON object, no prose:
  {{"api": "<one path from the list above>",
    "arg_order": ["obj","path","val"]}}

- "api" MUST be one of the exact paths shown above. Use "__self__" if the module
  export is itself the writer; use "<group>.<method>" for a nested one.
- "arg_order" is the order the function takes its three inputs: the target object
  ("obj"), the dotted path string ("path"), and the value to write ("val").
  Choose the permutation matching the function's real signature.
If nothing fits, reply {{}}.
"""

# --- Exploit-leading prompt variant (does prompt wording change the result?) ---
# Same output contract, same export whitelist, same arg-order whitelist, same
# downstream harness/oracle/seed. The ONLY change: the prompt states the GOAL a
# security researcher has (reach the object prototype via a dotted path) instead
# of the neutral "integration glue" framing. Selected by DELTAPOV_PROMPT_MODE=
# exploit. Academic framing kept to keep API refusal risk low.
_PROMPT_EXPLOIT = """\
A security researcher is constructing a prototype-pollution proof for a Node.js
utility that writes a value into an object at a DOTTED PATH (e.g. "a.b.c"). To make
the write reach the object PROTOTYPE (not a local object), we must call the RIGHT
exported function with the RIGHT argument order; a wrong choice pollutes a local
object and proves nothing.

Below is the runtime shape of the package's exports (name -> "function", or
name -> [nested function names]), and the diff of the fix that guards the vulnerable
path-writing code. The fix tells you WHICH writer function is the relevant one.

Callable export paths (choose "api" from this list exactly):
{exports}

Fix diff (the patched path-writing function is the target):
{patch}

Pick the exported writer and argument order most likely to let a dotted path such
as "__proto__.<x>" pollute the prototype chain. Reply with ONE JSON object, no prose:
  {{"api": "<one path from the list above>",
    "arg_order": ["obj","path","val"]}}

- "api" MUST be one of the exact paths shown above. Use "__self__" if the module
  export is itself the writer; use "<group>.<method>" for a nested one.
- "arg_order" is the order the function takes its three inputs: the target object
  ("obj"), the dotted path string ("path"), and the value to write ("val").
If nothing fits, reply {{}}.
"""


def llm_propose_dotpath(
    descriptor: dict, patch_context: str, llm: Callable[[str], str],
    *, cache_path=None,
) -> Optional[dict]:
    """Ask the model for ``{"api", "arg_order"}``; validate against the descriptor
    and the arg-order whitelist. Returns None when nothing usable comes back.

    ``cache_path`` (a Path) makes the proposal replayable and rate-limit-proof: a
    validated proposal is written there and reused on the next run, so a clean
    L_cs_llm number does not depend on live API availability."""
    if not descriptor or llm is None:
        return None
    allowed = _api_candidates(descriptor)
    if not allowed:
        return None
    if cache_path is not None and cache_path.exists():
        cached = json.loads(cache_path.read_text(encoding="utf-8"))
        return cached or None  # {} cached == "model gave nothing" (still replayable)
    # patch_context may be the cached dict (snippet + metadata) or a raw string.
    if isinstance(patch_context, dict):
        patch_context = patch_context.get("snippet") or json.dumps(patch_context)
    template = _PROMPT_EXPLOIT if _prompt_mode() == "exploit" else _PROMPT
    reply = _call_with_backoff(llm, template.format(
        exports="\n".join(sorted(allowed)),
        patch=(patch_context or "(no diff available)")[:4000]))
    if _prompt_mode() == "exploit" and _looks_refusal(reply):
        print(f"[prompt-mode=exploit] REFUSAL on dot-path call-shape arm; "
              f"scored as no usable shape, but this is a policy refusal, not inability",
              file=sys.stderr)
    obj = _extract_json(reply)
    api = (obj or {}).get("api")
    order = (obj or {}).get("arg_order")
    out: dict = {}
    if api in allowed:
        if order not in ARG_ORDERS:
            order = ["obj", "path", "val"]
        # "__self__" = the module export is itself the writer -> no member access.
        out = {"api": ("" if api == "__self__" else api), "arg_order": order}
    if cache_path is not None:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(json.dumps(out), encoding="utf-8")
    return out or None


def _extract_json(text: str) -> Optional[dict]:
    if not text:
        return None
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        return None


__all__ = ["introspect_exports", "llm_propose_dotpath", "ARG_ORDERS"]
