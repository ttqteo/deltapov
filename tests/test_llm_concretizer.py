"""Tests for the OpenRouter-backed LLM concretizer.

The concretizer takes ``(TaintSignature, z3_model, pov_template)`` and asks an
LLM to fill in concrete values (payload strings, parameter values) so the
template becomes a runnable PoV. We mock the HTTP layer with
``httpx.MockTransport`` — no real API calls in the test suite.
"""
from __future__ import annotations

import json

import httpx
import pytest

from deltapov.dte.path_diff import TaintPath
from deltapov.dte.taint_signature import TaintSignature
from deltapov.synthesis.llm_concretizer import (
    ConcretizationError,
    LLMConcretizer,
)


def _sig() -> TaintSignature:
    return TaintSignature(
        cve_id="CVE-2019-10744",
        cwe="CWE-1321",
        package="lodash",
        sigma=["object", "srcValue"],
        pi=[TaintPath(("baseMerge", "assignMergeValue", "assignValue"))],
        delta=["if (key === '__proto__') return"],
        not_san=["__proto__ guard"],
    )


def _ok_response(content: str, model: str = "openai/gpt-4o-mini") -> dict:
    return {
        "id": "gen-1",
        "model": model,
        "choices": [{"message": {"role": "assistant", "content": content}}],
    }


def _client_with(handler) -> httpx.Client:
    transport = httpx.MockTransport(handler)
    return httpx.Client(transport=transport, base_url="https://openrouter.ai/api/v1")


# Prompt construction

def test_build_prompt_includes_signature_model_and_template():
    c = LLMConcretizer(api_key="sk-test", client=_client_with(lambda r: httpx.Response(200, json=_ok_response("x"))))
    template = "var lodash = require('lodash'); lodash.merge({}, JSON.parse('{{PAYLOAD}}'));"
    prompt = c.build_prompt(_sig(), {"key": "__proto__", "value": "polluted"}, template)

    # Must surface every key piece of evidence so the LLM has enough context
    assert "CVE-2019-10744" in prompt
    assert "CWE-1321" in prompt
    assert "lodash" in prompt
    assert "__proto__" in prompt        # from z3 model
    assert "polluted" in prompt         # from z3 model
    assert "{{PAYLOAD}}" in prompt      # template placeholder verbatim
    assert "baseMerge" in prompt        # from sigma/pi path


# Happy path: API returns code, concretize() returns the JS body

def test_concretize_returns_code_from_response():
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("authorization")
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json=_ok_response(
            "var lodash = require('lodash');\nlodash.merge({}, JSON.parse('{\"__proto__\":{\"polluted\":true}}'));"
        ))

    c = LLMConcretizer(api_key="sk-test", client=_client_with(handler))
    result = c.concretize(_sig(), {"key": "__proto__"}, "var lodash = require('lodash');")

    assert "lodash.merge" in result.pov_code
    assert "__proto__" in result.pov_code
    assert result.attempts == 1
    # Auth header set correctly
    assert captured["auth"] == "Bearer sk-test"
    assert "/chat/completions" in captured["url"]
    # The request body forwards the prompt as a user message
    assert captured["body"]["messages"][0]["role"] == "user"


def test_concretize_strips_markdown_code_fence():
    """LLMs love wrapping code in ```js ... ``` — we must unwrap it."""
    fenced = "Here's the PoV:\n\n```js\nrequire('lodash').merge({}, x);\n```\n\nDone."

    def handler(request):
        return httpx.Response(200, json=_ok_response(fenced))

    c = LLMConcretizer(api_key="sk-test", client=_client_with(handler))
    result = c.concretize(_sig(), {}, "tpl")

    assert result.pov_code.strip().startswith("require('lodash')")
    assert "```" not in result.pov_code
    assert "Here's the PoV" not in result.pov_code


# Retry behaviour

def test_retries_on_timeout_then_succeeds():
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        if calls["n"] < 3:
            raise httpx.TimeoutException("simulated timeout")
        return httpx.Response(200, json=_ok_response("ok();"))

    c = LLMConcretizer(
        api_key="sk-test",
        client=_client_with(handler),
        max_retries=3,
        retry_backoff_s=0,  # no real sleeping in tests
    )
    result = c.concretize(_sig(), {}, "tpl")

    assert result.pov_code == "ok();"
    assert result.attempts == 3
    assert calls["n"] == 3


def test_retries_on_5xx_then_succeeds():
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(503, text="upstream unavailable")
        return httpx.Response(200, json=_ok_response("ok();"))

    c = LLMConcretizer(
        api_key="sk-test", client=_client_with(handler),
        max_retries=3, retry_backoff_s=0,
    )
    result = c.concretize(_sig(), {}, "tpl")

    assert result.pov_code == "ok();"
    assert result.attempts == 2


def test_does_not_retry_on_4xx():
    """4xx other than 429 (bad API key, malformed prompt) should fail fast."""
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        return httpx.Response(401, text="invalid api key")

    c = LLMConcretizer(
        api_key="sk-test", client=_client_with(handler),
        max_retries=3, retry_backoff_s=0,
    )
    with pytest.raises(ConcretizationError) as exc:
        c.concretize(_sig(), {}, "tpl")

    assert calls["n"] == 1
    assert "401" in str(exc.value)


def test_retries_on_429_then_succeeds():
    """429 (rate-limited — common on free tiers like llama-3.3-70b:free)
    must be retryable, NOT bucketed with the rest of 4xx."""
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        if calls["n"] < 3:
            return httpx.Response(429, text="rate limited")
        return httpx.Response(200, json=_ok_response("ok();"))

    c = LLMConcretizer(
        api_key="sk-test", client=_client_with(handler),
        max_retries=3, retry_backoff_s=0,
    )
    result = c.concretize(_sig(), {}, "tpl")
    assert result.attempts == 3
    assert calls["n"] == 3


def test_retries_on_429_honours_retry_after_header():
    """When Retry-After is present and small, the runner waits exactly that
    many seconds before retrying."""
    import time as _t
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(429, headers={"Retry-After": "1"}, text="slow down")
        return httpx.Response(200, json=_ok_response("ok();"))

    c = LLMConcretizer(
        api_key="sk-test", client=_client_with(handler),
        max_retries=3, retry_backoff_s=0,
    )
    t0 = _t.monotonic()
    result = c.concretize(_sig(), {}, "tpl")
    elapsed = _t.monotonic() - t0
    assert result.pov_code == "ok();"
    # Retry-After=1 → at least ~1 s elapsed
    assert elapsed >= 0.9, f"expected >=0.9s wait, got {elapsed}"


def test_raises_after_exhausting_retries():
    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        raise httpx.TimeoutException("always times out")

    c = LLMConcretizer(
        api_key="sk-test", client=_client_with(handler),
        max_retries=2, retry_backoff_s=0,
    )
    with pytest.raises(ConcretizationError) as exc:
        c.concretize(_sig(), {}, "tpl")

    assert calls["n"] == 2
    assert "retries exhausted" in str(exc.value).lower() or "timeout" in str(exc.value).lower()


# Configuration

def test_missing_api_key_raises(monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    # Block dotenv from re-populating the env from a developer's local .env
    monkeypatch.setattr(
        "deltapov.synthesis.llm_concretizer.load_dotenv",
        lambda *a, **k: False,
    )
    with pytest.raises(ConcretizationError):
        LLMConcretizer()  # no api_key arg, no env var → must fail


def test_patch_context_snippet_surfaces_in_prompt():
    """When the orchestrator attaches ``advisory_context['patch_context']``,
    the prompt must quote the snippet verbatim with absolute line numbers
    and the file + hunk range — so the LLM picks the RIGHT export name +
    signature instead of guessing (crud-file-server class of failure).

    Source of the snippet is patch.diff (a legitimate pipeline input);
    oracle.json must NOT be consulted here (it's the validator's ground
    truth, not a synthesis input).
    """
    c = LLMConcretizer(
        api_key="sk-test",
        client=_client_with(lambda r: httpx.Response(200, json=_ok_response("x"))),
    )
    advisory = {
        "patch_context": {
            "file": "crud-file-server.js",
            "hunk_range": "168-175",
            "snippet": "exports.handleRequest = function(vpath, path, req, res) {\n  // ...\n};",
            "snippet_start_line": 165,
        },
    }
    prompt = c.build_prompt(_sig(), {}, "tpl", advisory_context=advisory)
    assert "Pre-patch source around the modified hunk" in prompt
    assert "crud-file-server.js" in prompt
    assert "lines 168-175" in prompt
    assert "handleRequest" in prompt          # real export name surfaces
    assert "starting at line 165" in prompt   # absolute line anchoring
    assert "do NOT invent" in prompt          # explicit anti-guessing nudge


def test_patch_context_snippet_omitted_when_missing():
    """Backwards compat: advisory without ``patch_context`` produces a
    prompt without the snippet block — no surprise tokens for legacy
    paths (or when patch.diff yielded no qualifying JS hunk)."""
    c = LLMConcretizer(
        api_key="sk-test",
        client=_client_with(lambda r: httpx.Response(200, json=_ok_response("x"))),
    )
    prompt = c.build_prompt(_sig(), {}, "tpl", advisory_context={"summary": "x"})
    assert "Pre-patch source around the modified hunk" not in prompt


def test_previous_attempts_block_appears_in_prompt_with_witness():
    """Iterative refinement: when prior failed payloads are passed in, the
    prompt must surface them so the model can avoid the same approach."""
    c = LLMConcretizer(
        api_key="sk-test",
        client=_client_with(lambda r: httpx.Response(200, json=_ok_response("x"))),
    )
    prior = [{
        "attempt": 1,
        "pov_code": "require('lodash').merge({}, JSON.parse('{}'));",
        "sandbox_stdout": "no_trigger\n",
        "sandbox_stderr": "",
        "failure_class": "synthesis_no_trigger",
    }]
    prompt = c.build_prompt(_sig(), {}, "tpl", previous_attempts=prior)

    # Block header must signal refinement intent
    assert "Prior failed attempts" in prompt
    assert "do NOT repeat" in prompt
    # Failure context + payload must be visible verbatim (sans truncation)
    assert "Attempt 1" in prompt
    assert "synthesis_no_trigger" in prompt
    assert "lodash" in prompt          # from prior pov_code
    assert "no_trigger" in prompt      # from prior sandbox stdout


def test_previous_attempts_omitted_when_none():
    """Sanity: legacy callers passing no refinement context must get a
    prompt without the refinement block (no surprise tokens, no behavioural
    drift for the single-attempt path)."""
    c = LLMConcretizer(
        api_key="sk-test",
        client=_client_with(lambda r: httpx.Response(200, json=_ok_response("x"))),
    )
    prompt = c.build_prompt(_sig(), {}, "tpl")
    assert "Prior failed attempts" not in prompt


def test_previous_attempts_truncates_long_payload_and_streams():
    """Token budget: very long pov / stdout / stderr must be capped so a
    runaway attempt doesn't blow up the prompt."""
    c = LLMConcretizer(
        api_key="sk-test",
        client=_client_with(lambda r: httpx.Response(200, json=_ok_response("x"))),
    )
    prior = [{
        "attempt": 1,
        "pov_code": "x" * 5000,
        "sandbox_stdout": "y" * 5000,
        "sandbox_stderr": "z" * 5000,
        "failure_class": "synthesis_no_trigger",
    }]
    prompt = c.build_prompt(_sig(), {}, "tpl", previous_attempts=prior)
    # Each field truncates with a marker so the model knows it was cut.
    assert "(truncated)" in prompt
    # Prompt should still contain the refinement structure
    assert "Attempt 1" in prompt


def test_temperature_defaults_to_zero_in_request_body():
    """Default temperature must be 0 (deterministic), checked on the actual
    request body."""
    captured = {}

    def handler(request):
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json=_ok_response("ok();"))

    c = LLMConcretizer(api_key="sk-test", client=_client_with(handler))
    c.concretize(_sig(), {}, "tpl")
    assert captured["body"]["temperature"] == 0.0


def test_temperature_per_call_override_wins_over_default():
    """Orchestrator's best-of-N loop bumps temperature per attempt — verify
    the per-call kwarg overrides the instance default."""
    captured = {}

    def handler(request):
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json=_ok_response("ok();"))

    c = LLMConcretizer(api_key="sk-test", client=_client_with(handler), temperature=0.0)
    c.concretize(_sig(), {}, "tpl", temperature=0.7)
    assert captured["body"]["temperature"] == 0.7


def test_structured_output_sends_response_format_and_parses_json():
    """When ``use_structured_output=True``, the request must declare a
    json_schema response_format AND the parser must pull ``pov_code`` out
    of the JSON envelope."""
    captured = {}

    def handler(request):
        captured["body"] = json.loads(request.content)
        envelope = json.dumps({
            "pov_code": "require('lodash').merge({}, x);",
            "rationale": "prototype pollution via key=__proto__",
        })
        return httpx.Response(200, json=_ok_response(envelope))

    c = LLMConcretizer(
        api_key="sk-test", client=_client_with(handler),
        use_structured_output=True,
    )
    result = c.concretize(_sig(), {}, "tpl")
    assert captured["body"]["response_format"]["type"] == "json_schema"
    assert "lodash" in result.pov_code
    assert "rationale" not in result.pov_code  # only the JS string survives


def test_structured_output_falls_back_to_fence_extractor_on_malformed_json():
    """If the provider ignores response_format and returns a markdown fence,
    we must not crash — fall back gracefully to the legacy extractor."""

    def handler(request):
        return httpx.Response(200, json=_ok_response("```js\nrequire('x');\n```"))

    c = LLMConcretizer(
        api_key="sk-test", client=_client_with(handler),
        use_structured_output=True,
    )
    result = c.concretize(_sig(), {}, "tpl")
    assert result.pov_code.strip() == "require('x');"


def test_picks_up_api_key_from_env(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-from-env")
    captured = {}

    def handler(request):
        captured["auth"] = request.headers.get("authorization")
        return httpx.Response(200, json=_ok_response("ok();"))

    c = LLMConcretizer(client=_client_with(handler))
    c.concretize(_sig(), {}, "tpl")
    assert captured["auth"] == "Bearer sk-from-env"
