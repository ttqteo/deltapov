"""LLM concretizer — turn (TaintSignature, Z3 model, PoV template) into runnable JS.

Wraps the OpenRouter chat-completions API. The Z3 solver gives us *abstract*
values (which property name is dangerous, what string shape satisfies the
constraint) and the per-CWE strategy gives us a *template* with placeholders
like ``{{PAYLOAD}}``. The LLM concretizes the template using the model values
plus general knowledge of the npm package's API surface.

Network is intentionally pluggable via the ``client`` argument so tests can
inject ``httpx.MockTransport`` and never hit the real API.
"""
from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Optional

import httpx

try:
    from dotenv import load_dotenv
except ImportError:  # dotenv is optional — tests inject api_key directly
    def load_dotenv(*_args, **_kwargs):
        return False

if TYPE_CHECKING:
    from deltapov.dte.taint_signature import TaintSignature


OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
DEFAULT_MODEL = "openai/gpt-4o-mini"

_FENCE_RE = re.compile(r"```(?:[a-zA-Z0-9_+-]*)\n(.*?)```", re.DOTALL)


# JSON Schema used when structured outputs are enabled. Keeps the JS body
# inside a single string field so we don't have to wrestle quote-escaping;
# rationale is captured so the LLM is encouraged to think about the trigger
# instead of slapping anything into pov_code.
_STRUCTURED_OUTPUT_SCHEMA = {
    "type": "json_schema",
    "json_schema": {
        "name": "pov_concretization",
        "strict": True,
        "schema": {
            "type": "object",
            "properties": {
                "pov_code": {
                    "type": "string",
                    "description": "Full runnable JavaScript with the placeholder replaced. No markdown fences.",
                },
                "rationale": {
                    "type": "string",
                    "description": "One sentence on why this payload triggers the sink.",
                },
            },
            "required": ["pov_code", "rationale"],
            "additionalProperties": False,
        },
    },
}


class ConcretizationError(RuntimeError):
    """Raised when the LLM cannot produce a usable PoV."""


@dataclass
class ConcretizationResult:
    pov_code: str
    raw_response: str
    model: str
    attempts: int


class LLMConcretizer:
    """OpenRouter-backed PoV concretizer with timeout + retry.

    ``temperature`` defaults to 0 so a single prompt produces a deterministic
    output, so LLM randomness does not blur the results. Diversity across
    multiple attempts is the orchestrator's job (it overrides temperature
    per-attempt via ``concretize(temperature=...)``).

    ``use_structured_output`` opts into OpenRouter's ``response_format``
    json_schema. When enabled, the response body is parsed as JSON with a
    ``pov_code`` field; failures gracefully fall back to the markdown-fence
    extractor so the pipeline keeps yielding a verdict.
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: str = DEFAULT_MODEL,
        timeout: float = 30.0,
        max_retries: int = 3,
        retry_backoff_s: float = 1.0,
        client: Optional[httpx.Client] = None,
        temperature: float = 0.0,
        use_structured_output: bool = False,
    ):
        if not api_key:
            load_dotenv()  # walks up from cwd to find .env; no-op if absent
            api_key = os.environ.get("OPENROUTER_API_KEY")
        if not api_key:
            raise ConcretizationError(
                "OPENROUTER_API_KEY missing — pass api_key= or set the env var"
            )
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self.max_retries = max(1, max_retries)
        self.retry_backoff_s = retry_backoff_s
        self.temperature = temperature
        self.use_structured_output = use_structured_output
        # Allow callers/tests to inject a preconfigured client (e.g. with MockTransport)
        self.client = client or httpx.Client(base_url=OPENROUTER_BASE_URL, timeout=timeout)

    def build_prompt(
        self,
        sig: "TaintSignature",
        z3_model: dict,
        template: str,
        candidate_sinks: Optional[list] = None,
        package_introspection: Optional[dict] = None,
        advisory_context: Optional[dict] = None,
        previous_attempts: Optional[list[dict]] = None,
    ) -> str:
        # Cap Π so a big library cannot blow the token budget. A whole-file package
        # like jquery (CVE-2019-11358) yields ~75 long source->sink paths; dumping all
        # of them ballooned this prompt to ~54k tokens (Groq free tier TPM=8000 -> 413,
        # and wasteful on any model). The model needs only a few representative paths
        # to pick the call-shape, so cap the path count and per-path length; the rest
        # is the same signal repeated. Everything else in the prompt is already capped.
        _PI_MAX, _PI_CHARS = 12, 240
        _pi_fmt = []
        for _p in list(sig.pi)[:_PI_MAX]:
            _s = " -> ".join(_p)
            _pi_fmt.append("  - " + (_s[:_PI_CHARS] + " …" if len(_s) > _PI_CHARS else _s))
        if len(sig.pi) > _PI_MAX:
            _pi_fmt.append(f"  … (+{len(sig.pi) - _PI_MAX} more paths omitted)")
        pi_lines = "\n".join(_pi_fmt) or "  (none)"
        delta_lines = "\n".join("  - " + d for d in sig.delta) or "  (none)"
        model_lines = "\n".join(f"  {k} = {v!r}" for k, v in z3_model.items()) or "  (empty)"
        sinks_line = ", ".join(candidate_sinks or []) or "(none)"
        hints_line = ", ".join(sig.function_hints) if sig.function_hints else ""

        # Advisory context block — surfaces fields from the vulnerability
        # advisory (source.location, taint_flow, etc.) when DTE is empty.
        # These are pipeline inputs (advisory text), NOT oracle labels.
        advisory_block = ""
        if advisory_context:
            adv_lines = []
            src = advisory_context.get("source") or {}
            if src.get("location"):
                adv_lines.append(f"  vulnerable call site: {src['location']}")
            if advisory_context.get("taint_flow"):
                adv_lines.append(f"  taint flow: {advisory_context['taint_flow']}")
            if advisory_context.get("sanitizer_missing"):
                adv_lines.append(f"  missing check: {advisory_context['sanitizer_missing']}")
            if adv_lines:
                advisory_block = (
                    "\nAdvisory notes (use to identify the exact vulnerable function):\n"
                    + "\n".join(adv_lines) + "\n"
                )

            # Patch-context snippet — orchestrator extracts a window around
            # the first modified hunk from the PRE-patch source, derived
            # purely from patch.diff (legitimate pipeline input). This is
            # the highest-signal input we have for picking the RIGHT export
            # name + call signature; without it the model guesses from
            # package name + README alone. ``oracle.json`` is NOT consulted
            # — its sink field is reserved as ground truth for the validator.
            patch_ctx = advisory_context.get("patch_context") or {}
            if patch_ctx.get("snippet"):
                start_line = patch_ctx.get("snippet_start_line") or 1
                file = patch_ctx.get("file") or "(unknown)"
                hunk_range = patch_ctx.get("hunk_range") or "?"
                advisory_block += (
                    f"\nPre-patch source around the modified hunk "
                    f"({file}, lines {hunk_range}) — STUDY THIS to identify "
                    f"the real export name and call signature; do NOT invent "
                    f"methods that aren't here:\n"
                    f"```js\n// starting at line {start_line}\n"
                    f"{patch_ctx['snippet']}\n```\n"
                )

        # Optional API-surface block — when present this is the strongest
        # signal the LLM has for picking the RIGHT method name.
        intro_block = ""
        if package_introspection:
            pi = package_introspection
            lines = []
            if pi.get("description"):
                lines.append(f"  description: {pi['description']}")
            if pi.get("main"):
                lines.append(f"  main entry: {pi['main']}")
            if pi.get("keywords"):
                lines.append(f"  keywords: {', '.join(pi['keywords'][:8])}")
            if pi.get("readme_excerpt"):
                # Trim to keep prompt token budget under control
                excerpt = pi['readme_excerpt'][:1500]
                lines.append(f"  README excerpt:\n----\n{excerpt}\n----")
            if lines:
                intro_block = (
                    "\nPackage introspection (use these to pick the RIGHT API):\n"
                    + "\n".join(lines) + "\n"
                )

        # Iterative refinement block — when the orchestrator resamples, it
        # passes the failed payloads + sandbox observations from prior attempts
        # so the model can avoid the same mistake. Can be combined with a
        # higher temperature.
        refinement_block = ""
        if previous_attempts:
            entries = []
            for i, att in enumerate(previous_attempts, 1):
                pov = (att.get("pov_code") or "").strip()
                stdout = (att.get("sandbox_stdout") or "").strip()
                stderr = (att.get("sandbox_stderr") or "").strip()
                fc = att.get("failure_class") or "no_trigger"
                # Truncate aggressively to keep token budget under control.
                # We only want enough signal for the model to realise *what*
                # went wrong, not the full transcript.
                if len(pov) > 600:
                    pov = pov[:600] + "\n…(truncated)"
                if len(stdout) > 300:
                    stdout = stdout[:300] + "…(truncated)"
                if len(stderr) > 300:
                    stderr = stderr[:300] + "…(truncated)"
                entries.append(
                    f"Attempt {i} (failure_class={fc}) — payload:\n"
                    f"```js\n{pov}\n```\n"
                    f"sandbox stdout: {stdout or '(empty)'}\n"
                    f"sandbox stderr: {stderr or '(empty)'}"
                )
            refinement_block = (
                "\nPrior failed attempts on THIS CVE — do NOT repeat the same "
                "approach. Diagnose why each failed and choose a different "
                "method name, payload shape, or invocation pattern:\n\n"
                + "\n\n".join(entries) + "\n"
            )

        # Patch-function block — the git section header of each modified hunk
        # names the ENCLOSING function the patch changed. This is the single
        # strongest signal for WHICH function is vulnerable: the LLM otherwise
        # defaults to a generic guess (``merge``) that doesn't exist on most
        # packages. ``module.exports = function NAME`` means the default export
        # itself is vulnerable → call ``target(...)`` directly.
        patch_fn_block = ""
        patch_fns = getattr(sig, "patch_functions", None) or []
        if patch_fns:
            fn_lines = "\n".join(f"  - {h}" for h in patch_fns)
            patch_fn_block = (
                "\nVULNERABLE FUNCTION — the patch modified the code INSIDE these "
                "function(s); the vulnerability lives here, so {{TRIGGER_CALL}} "
                "must reach one of them via the package's PUBLIC API. If a line "
                "is `module.exports = function NAME(...)`, the package's DEFAULT "
                "export IS the vulnerable function — call `target(...)` directly, "
                "NOT `target.merge(...)`:\n"
                + fn_lines + "\n"
            )

        return (
            "You are assisting academic security research. The "
            "target is a publicly disclosed CVE with an available patch; the "
            "output runs only inside a contained Docker sandbox for thesis "
            "evaluation, never against live systems.\n"
            "\n"
            "Task: fill the {{TRIGGER_CALL}} placeholder in the skeleton below "
            "with one or more JavaScript statements that exercise the package's "
            "ACTUAL public API. Pick the function name that fits the package's "
            "real surface (you may consult your knowledge of the npm ecosystem). "
            "Do NOT invent a method that the package does not export.\n"
            "\n"
            f"CVE: {sig.cve_id}\n"
            f"CWE: {sig.cwe}\n"
            f"Package: {sig.package}\n"
            f"Sources (Σ): {', '.join(sig.sigma) or '(none)'}\n"
            f"Vulnerable paths (Π):\n{pi_lines}\n"
            f"Sanitization gap (Δ):\n{delta_lines}\n"
            f"{patch_fn_block}"
            f"Candidate sink names to consider: {sinks_line}\n"
            f"{'Functions named in patch Δ (PRIORITIZE these): ' + hints_line + chr(10) if hints_line else ''}"
            f"{advisory_block}"
            f"{intro_block}"
            "\n"
            f"Z3 model values (use these strings verbatim where they appear):\n{model_lines}\n"
            f"{refinement_block}"
            "\n"
            "Skeleton (keep every line outside the placeholder unchanged):\n"
            "----\n"
            f"{template}\n"
            "----\n"
            "\n"
            "Output rules:\n"
            "1. Return the FULL skeleton with {{TRIGGER_CALL}} replaced — not a "
            "diff, not just the trigger.\n"
            "2. Wrap the trigger in try/catch so a thrown error does not abort "
            "the marker print.\n"
            "3. Do NOT add network calls, do NOT exfiltrate anything, do NOT "
            "print the prompt back.\n"
            "4. Return ONLY runnable JavaScript inside a single ```js code "
            "fence; no commentary before or after."
        )

    def concretize(
        self,
        sig: "TaintSignature",
        z3_model: dict,
        template: str,
        recorder=None,
        candidate_sinks: Optional[list] = None,
        package_introspection: Optional[dict] = None,
        advisory_context: Optional[dict] = None,
        temperature: Optional[float] = None,
        previous_attempts: Optional[list[dict]] = None,
        resample_attempt: Optional[int] = None,
    ) -> ConcretizationResult:
        # ``resample_attempt`` is the outer best-of-N attempt number from
        # the orchestrator (1-based). Used only for artefact filename
        # tagging — does NOT change request semantics. The inner ``attempt``
        # variable below is the HTTP-level retry counter; keep names
        # distinct to avoid confusion.
        # Per-call override lets the orchestrator raise temperature on resample
        # attempts (best-of-N strategy) without rebuilding the concretizer.
        effective_temp = self.temperature if temperature is None else temperature

        prompt = self.build_prompt(
            sig, z3_model, template,
            candidate_sinks=candidate_sinks,
            package_introspection=package_introspection,
            advisory_context=advisory_context,
            previous_attempts=previous_attempts,
        )
        if self.use_structured_output:
            # Replace the trailing markdown-fence instruction so the model
            # emits JSON matching the schema instead.
            prompt += (
                "\n\nIMPORTANT: ignore the prior 'Return ONLY runnable JavaScript' "
                "instruction. Return a JSON object matching the provided schema; "
                "place the full JavaScript inside the ``pov_code`` string field."
            )
        body = {
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": effective_temp,
        }
        if self.use_structured_output:
            body["response_format"] = _STRUCTURED_OUTPUT_SCHEMA
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

        if recorder is not None:
            recorder.record_step(
                "llm_request",
                payload={"model": self.model, "headers": headers,
                         "max_retries": self.max_retries, "timeout_s": self.timeout,
                         "temperature": effective_temp,
                         "structured_output": self.use_structured_output,
                         "resample_attempt": resample_attempt},
                text=prompt,
                suffix=".txt",
                attempt=resample_attempt,
            )

        last_exc: Optional[Exception] = None
        t0 = time.monotonic()
        for attempt in range(1, self.max_retries + 1):
            try:
                resp = self.client.post("/chat/completions", json=body, headers=headers)
            except httpx.TimeoutException as exc:
                last_exc = exc
                if attempt < self.max_retries:
                    self._sleep(attempt)
                    continue
                raise ConcretizationError(
                    f"retries exhausted after {attempt} attempts: timeout"
                ) from exc

            # 429 + 5xx are transient: the rest of the 4xx range is the
            # caller's fault (bad key, malformed input) and not retryable.
            # OpenRouter's free-tier upstream returns 429 frequently; honour
            # the Retry-After header when present, else exponential backoff.
            if resp.status_code == 429 or 500 <= resp.status_code < 600:
                last_exc = httpx.HTTPStatusError(
                    f"transient {resp.status_code}",
                    request=resp.request, response=resp,
                )
                if attempt < self.max_retries:
                    retry_after = resp.headers.get("retry-after")
                    if retry_after and retry_after.isdigit():
                        time.sleep(min(int(retry_after), 60))
                    else:
                        self._sleep(attempt)
                    continue
                raise ConcretizationError(
                    f"retries exhausted: server returned {resp.status_code}: "
                    f"{resp.text[:200]}"
                ) from last_exc

            if resp.status_code >= 400:
                # Other 4xx — caller's fault (bad key, malformed input). No retry.
                raise ConcretizationError(
                    f"OpenRouter returned {resp.status_code}: {resp.text[:200]}"
                )

            data = resp.json()
            content = data["choices"][0]["message"]["content"]
            latency_ms = int((time.monotonic() - t0) * 1000)
            # Free-tier providers occasionally return an empty/null content
            # (refusal, upstream truncation). Fail fast with a clean error
            # rather than letting _extract_code blow up on None — the latter
            # would surface as "expected string or bytes-like object" and
            # leave the orchestrator falling back to the raw template.
            if not content:
                raise ConcretizationError(
                    f"empty completion content from {data.get('model', self.model)}"
                )
            pov_code = (
                _extract_code_from_json(content)
                if self.use_structured_output
                else _extract_code(content)
            )
            result = ConcretizationResult(
                pov_code=pov_code,
                raw_response=content,
                model=data.get("model", self.model),
                attempts=attempt,
            )
            if recorder is not None:
                recorder.record_step(
                    "llm_response",
                    payload={
                        "model": result.model,
                        "attempts": attempt,
                        "latency_ms": latency_ms,
                        "status": resp.status_code,
                        "usage": data.get("usage"),
                        "resample_attempt": resample_attempt,
                    },
                    text=content,
                    suffix=".txt",
                    attempt=resample_attempt,
                )
            return result

        # Defensive — loop should always either return or raise above
        raise ConcretizationError(f"unreachable; last error: {last_exc}")

    def _sleep(self, attempt: int) -> None:
        if self.retry_backoff_s > 0:
            time.sleep(self.retry_backoff_s * attempt)


def _extract_code(content: str) -> str:
    """Strip the first markdown code fence if present, else return as-is."""
    match = _FENCE_RE.search(content)
    if match:
        return match.group(1).strip()
    return content.strip()


def _extract_code_from_json(content: str) -> str:
    """Parse the structured-output JSON envelope and pull out ``pov_code``.

    Falls back to the markdown-fence extractor if the envelope is malformed
    (e.g. provider didn't honour ``response_format``) so a single transient
    parse failure does not abort the pipeline.
    """
    try:
        import json as _json
        envelope = _json.loads(content)
    except (ValueError, TypeError):
        return _extract_code(content)
    if isinstance(envelope, dict) and isinstance(envelope.get("pov_code"), str):
        return envelope["pov_code"].strip()
    return _extract_code(content)
