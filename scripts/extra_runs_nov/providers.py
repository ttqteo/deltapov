"""LLM callers for the two models of 2026-11-21. The prompt text is the layer's own.

  anthropic  native Messages API, ANTHROPIC_API_KEY, model from REFLECT_MODEL (default
             claude-opus-4-8). The API answered 400 to a ``temperature`` field, so none is sent.
  river      OpenAI-compatible endpoint, RIVER_API_KEY, model from REFLECT_MODEL (default
             deepseek-ai/DeepSeek-V4.1-Flash-1017), temperature 0.

A refusal is returned as an empty proposal, which sends the layer to its rule sweep. The prompt is
never reworded.
"""
from __future__ import annotations

import os
import time

import httpx

from deltapov.synthesis.llm_concretizer import load_dotenv


def _post(client: httpx.Client, path: str, headers: dict, body: dict, retry: tuple) -> dict:
    for attempt in range(6):
        r = client.post(path, headers=headers, json=body)
        if r.status_code in retry:
            time.sleep(3 * (attempt + 1))
            continue
        break
    r.raise_for_status()
    return r.json()


def _anthropic():
    key = os.environ["ANTHROPIC_API_KEY"]
    model = os.environ.get("REFLECT_MODEL") or "claude-opus-4-8"
    effort = os.environ.get("ANTHROPIC_EFFORT") or "medium"
    client = httpx.Client(base_url="https://api.anthropic.com", timeout=600)

    def call(prompt: str) -> str:
        data = _post(client, "/v1/messages",
                     {"x-api-key": key, "anthropic-version": "2026-10-21",
                      "content-type": "application/json"},
                     {"model": model, "max_tokens": 8192,
                      "messages": [{"role": "user", "content": prompt}],
                      "output_config": {"effort": effort}},
                     (429, 500, 502, 503, 529))
        if data.get("stop_reason") == "refusal":
            return ""
        return "".join(b.get("text", "") for b in (data.get("content") or [])
                       if b.get("type") == "text")
    return call


def _river():
    key = os.environ["RIVER_API_KEY"]
    model = os.environ.get("REFLECT_MODEL") or "deepseek-ai/DeepSeek-V4.1-Flash-1017"
    client = httpx.Client(base_url="https://api.river.ai/v1", timeout=120)

    def call(prompt: str) -> str:
        data = _post(client, "/chat/completions", {"Authorization": f"Bearer {key}"},
                     {"model": model, "temperature": 0,
                      "messages": [{"role": "user", "content": prompt}]},
                     (429, 500, 502, 503))
        return data["choices"][0]["message"]["content"]
    return call


def make_caller(provider: str):
    """callable(prompt) -> text for ``anthropic`` or ``river``."""
    load_dotenv()
    return {"anthropic": _anthropic, "river": _river}[provider]()
