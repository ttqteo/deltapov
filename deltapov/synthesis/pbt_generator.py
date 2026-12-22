"""PBT generator — render the fixed fast-check harness with an injected spec.

The generator owns no generation logic itself: the spec is produced by a
strategy's ``build_generator_spec`` (deterministic rule), and the harness JS is
a fixed audited file. This module only substitutes the spec into the template.
"""
from __future__ import annotations

import json
from pathlib import Path

_HARNESS_PATH = Path(__file__).resolve().parents[1] / "harness" / "pbt_harness.js"
_PLACEHOLDER = "__SPEC_JSON__"


class PBTGenerator:
    def __init__(self, harness_path: Path = _HARNESS_PATH):
        self._template = harness_path.read_text(encoding="utf-8")

    def render_harness(self, spec: dict) -> str:
        """Return runnable JS: the fixed harness with ``spec`` injected as JSON."""
        return self._template.replace(_PLACEHOLDER, json.dumps(spec))
