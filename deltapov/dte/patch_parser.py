"""Parse a unified diff string into structured fields needed by DTE.

Used to feed `path_diff` and `taint_signature` with:
- which files were touched
- which lines were added/removed (forms the basis of Δ — sanitization-gap delta)
- hunk locations to focus CPG queries on changed regions
"""
from __future__ import annotations

import re
from typing import TypedDict

from unidiff import PatchSet

# Section headers that name a test, not vulnerable code (``test(...)``,
# ``it(...)``, ``describe(...)``). These slip past the test-file path filter
# when the patch adds a test inside a non-``/test/`` file, and would mislead
# the PoV synthesizer toward a test function name.
_TEST_HEADER_RE = re.compile(r"^\s*(test|it|describe|context|specify)\s*\(")


class Hunk(TypedDict):
    file: str
    source_start: int
    source_length: int
    target_start: int
    target_length: int


class PatchInfo(TypedDict):
    files_changed: list[str]
    added_lines: list[str]
    removed_lines: list[str]
    hunks: list[Hunk]
    # The text after ``@@ ... @@`` on each hunk — git's "section heading", i.e.
    # the enclosing function/declaration the hunk lives in (e.g.
    # ``module.exports = function extend() {``). This pinpoints WHICH function
    # the patch modified — the highest-signal hint for picking the public API
    # to call in PoV synthesis.
    section_headers: list[str]


def parse_patch(diff_text: str) -> PatchInfo:
    """Parse a unified diff into a structured `PatchInfo` dict.

    Stripped lines are returned (no leading +/- markers, trimmed whitespace) so
    callers can match against CPG node code without worrying about diff syntax.
    """
    patch = PatchSet(diff_text)
    files_changed: list[str] = []
    added_lines: list[str] = []
    removed_lines: list[str] = []
    hunks: list[Hunk] = []
    section_headers: list[str] = []

    for patched_file in patch:
        files_changed.append(patched_file.path)
        for hunk in patched_file:
            header = (getattr(hunk, "section_header", "") or "").strip()
            # Skip test hunks: their section header names a test fn, not the
            # vulnerable code — by file path OR by a ``test(...)``-shaped header
            # (patches often add the regression test inside a non-/test/ file).
            is_test_path = "/test" in patched_file.path or patched_file.path.startswith("test")
            if (header and header not in section_headers
                    and not is_test_path and not _TEST_HEADER_RE.match(header)):
                section_headers.append(header)
            hunks.append(
                Hunk(
                    file=patched_file.path,
                    source_start=hunk.source_start,
                    source_length=hunk.source_length,
                    target_start=hunk.target_start,
                    target_length=hunk.target_length,
                )
            )
            for line in hunk:
                value = line.value.rstrip("\n").strip()
                if not value:
                    continue
                if line.is_added:
                    added_lines.append(value)
                elif line.is_removed:
                    removed_lines.append(value)

    return PatchInfo(
        files_changed=files_changed,
        added_lines=added_lines,
        removed_lines=removed_lines,
        hunks=hunks,
        section_headers=section_headers,
    )
