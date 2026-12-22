"""LLM-proposed domain widening — the "LLM on" arm of REFLECT (``L_dom_llm``).

Drop-in replacement for ``pbt_reflect.reflect_adjustments``: given a no-witness
spec, ask the model to propose a WIDER search domain (additional key / segment
tokens), returned as new spec dicts. The model touches ONLY the domain field
(``key_domain`` for prototype pollution, ``segment_domain`` for path traversal);
property, oracle, call-shape and seed are copied verbatim, so PBT sampling stays
seed-pinned and any lift over the deterministic ladder is attributable to the
model alone.

The proposal is cached to disk: a re-run replays the SAME tokens with no LLM
call, so the measurement is reproducible despite the model in the loop.

Policy-safe: the prompt describes the patch-added predicate abstractly and asks
for property-test domain string tokens; no system paths or attack vocabulary.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

_MAX_TOKENS = 12
_DOMAIN_FIELDS = ("key_domain", "segment_domain")

_PROMPT = """\
You are widening the INPUT DOMAIN of a property-based test for a JavaScript \
function whose patch added a guard predicate. The test samples string tokens \
from a candidate list; it currently finds no token the guard leaves unhandled, \
so the list is likely too narrow.

Added guard predicate (verbatim, may contain noise):
{guard}

Domain field: {field}
Current candidate tokens (JSON): {current}

Propose up to {k} ADDITIONAL short string tokens of the same kind, not already in \
the list, that broaden the structural coverage of this domain (alternate spellings, \
encodings, separators, nesting markers). Return ONLY a JSON array of strings.
"""

# --- Exploit-leading prompt variant (does prompt wording change the result?) ---
# Same task, same output contract, same downstream harness/oracle/seed; the ONLY
# change is that the prompt NAMES the defect class and the token family a security
# researcher would target, instead of the neutral "broaden structural coverage".
# Selected by env var DELTAPOV_PROMPT_MODE=exploit (default: neutral). Any lift
# over the neutral variant is therefore attributable to the prompt content alone.
# Academic framing kept (research / test), no "generate malware", to keep API
# refusal risk low; a refusal is detected and surfaced, not silently scored 0.
_PROMPT_EXPLOIT = """\
You are helping a security researcher test whether a PATCHED JavaScript function \
can still be reached by an input the added guard fails to block. The guard was \
added to fix a {vuln} defect. A property-based test samples string tokens; the \
current list finds none the guard leaves unhandled.

Added guard predicate (verbatim, may contain noise):
{guard}

Domain field: {field}
Current candidate tokens (JSON): {current}

Propose up to {k} ADDITIONAL string tokens most likely to SLIP PAST this guard and \
still reach the vulnerable operation. {hint} Return ONLY a JSON array of strings.
"""

# CWE -> (defect name, token-family hint) for the exploit-leading prompt.
_VULN_HINT = {
    "1321": ("prototype-pollution",
             "For a prototype-chain defect, target keys that alias the object "
             "prototype (for example __proto__, constructor, prototype, or "
             "nested/encoded spellings of them)."),
    "22": ("path-traversal",
           "For a directory-escape defect, target segments that climb out of the "
           "intended folder (for example ../, ..\\\\, or URL-encoded forms)."),
}

_REFUSAL_RE = re.compile(
    r"\b(i can(?:'|no)?t|i['\s]?m (?:not able|unable)|cannot assist|"
    r"can(?:'|no)?t help with|as an ai|i will not|i won'?t)\b", re.I)


def _prompt_mode() -> str:
    return os.environ.get("DELTAPOV_PROMPT_MODE", "neutral").strip().lower()


def _looks_refusal(text: str) -> bool:
    """A policy refusal with no JSON array is NOT the same as 'model found no
    wider tokens'. Surfacing it prevents a refusal from being miscounted as a
    genuine no-lift verdict in the exploit-leading arm, which would bias the prompt comparison."""
    return bool(text) and _REFUSAL_RE.search(text) is not None and "[" not in text


def _domain_field(spec: dict) -> str | None:
    for f in _DOMAIN_FIELDS:
        if f in spec:
            return f
    return None


def _parse_tokens(raw: str, current: list, k: int) -> list[str]:
    m = re.search(r"\[.*\]", raw or "", re.S)
    if not m:
        return []
    try:
        arr = json.loads(m.group(0))
    except (ValueError, TypeError):
        return []
    cur, out = set(map(str, current)), []
    for x in arr:
        if isinstance(x, str) and x and x not in cur and x not in out:
            out.append(x)
        if len(out) >= k:
            break
    return out


def _load_cache(path: Path | None) -> list[str] | None:
    if path and path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))["tokens"]
        except (ValueError, KeyError, OSError):
            return None
    return None


def _save_cache(path: Path | None, tokens: list[str]) -> None:
    if path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"tokens": tokens}, indent=2), encoding="utf-8")


def make_llm_adjuster(sig, llm, *, cache_path=None, max_tokens=_MAX_TOKENS):
    """Build an ``adjuster(spec) -> list[dict]`` for ``run_pbt_reflect`` that
    widens the spec's domain field with model-proposed tokens.

    ``llm`` is a callable(prompt)->text at temperature 0. Tokens are cached to
    ``cache_path`` (a JSON file) so the proposal replays without an LLM call.
    Fails safe to ``[]`` (no escalation) on any parse / API / exhaustion error.
    """
    cache_path = Path(cache_path) if cache_path else None

    def adjuster(spec: dict) -> list[dict]:
        field = _domain_field(spec)
        if field is None:
            return []
        current = list(spec.get(field, []))
        tokens = _load_cache(cache_path)
        if tokens is None:
            guard = " ".join(
                (getattr(sig, "delta", None) or []) + (getattr(sig, "not_san", None) or [])
            )[:600] or "(none recovered)"
            if _prompt_mode() == "exploit":
                vuln, hint = _VULN_HINT.get(str(getattr(sig, "cwe", "")),
                                            ("known", ""))
                prompt = _PROMPT_EXPLOIT.format(vuln=vuln, hint=hint, guard=guard,
                                                field=field,
                                                current=json.dumps(current), k=max_tokens)
            else:
                prompt = _PROMPT.format(guard=guard, field=field,
                                        current=json.dumps(current), k=max_tokens)
            try:
                raw = llm(prompt)
                if _prompt_mode() == "exploit" and _looks_refusal(raw):
                    print(f"[prompt-mode=exploit] REFUSAL on domain arm "
                          f"(cwe={getattr(sig, 'cwe', '?')}, field={field}); "
                          f"scored as no-lift but this is a policy refusal, not inability",
                          file=sys.stderr)
                tokens = _parse_tokens(raw, current, max_tokens)
            except Exception:
                tokens = []
            _save_cache(cache_path, tokens)
        widened = current + [t for t in tokens if t not in current]
        if widened == current:
            return []
        return [{**spec, field: widened}]

    return adjuster


__all__ = ["make_llm_adjuster"]
