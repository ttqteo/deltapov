"""Tests for deltapov.dte.patch_parser."""
from pathlib import Path

import pytest

from deltapov.dte.patch_parser import parse_patch

LODASH_PATCH = Path(__file__).resolve().parents[1] / "dataset" / "npm" / "CVE-2019-10744" / "patch.diff"


def test_parse_returns_required_keys():
    diff = "diff --git a/foo.js b/foo.js\nindex 000..111 100644\n--- a/foo.js\n+++ b/foo.js\n@@ -1,1 +1,1 @@\n-old\n+new\n"
    result = parse_patch(diff)
    assert set(result.keys()) >= {"files_changed", "added_lines", "removed_lines", "hunks"}


def test_parse_simple_diff():
    diff = (
        "diff --git a/foo.js b/foo.js\n"
        "index 000..111 100644\n"
        "--- a/foo.js\n"
        "+++ b/foo.js\n"
        "@@ -1,1 +1,2 @@\n"
        "-old line\n"
        "+new line\n"
        "+extra line\n"
    )
    result = parse_patch(diff)
    assert result["files_changed"] == ["foo.js"]
    assert "old line" in result["removed_lines"]
    assert "new line" in result["added_lines"]
    assert "extra line" in result["added_lines"]
    assert len(result["hunks"]) == 1


def test_parse_lodash_patch_real():
    if not LODASH_PATCH.exists():
        pytest.skip(f"lodash patch not found at {LODASH_PATCH}")
    diff = LODASH_PATCH.read_text()
    result = parse_patch(diff)

    # The lodash CVE-2019-10744 patch touches lodash.js (and test/test.js)
    assert any("lodash.js" in f for f in result["files_changed"])

    # Patch added a `safeGet` helper guarding `__proto__` / `prototype`
    # property access — the canonical lodash 4.17.11 sanitisation gap fix.
    # (An earlier sailshq fork PR patch referenced "constructor"; the dataset now
    # points at the canonical upstream commit recorded in dataset/npm/index.csv.)
    assert any("__proto__" in line for line in result["added_lines"])

    # At least one hunk in lodash.js
    lodash_hunks = [h for h in result["hunks"] if "lodash.js" in h["file"]]
    assert len(lodash_hunks) >= 1


def test_parse_multifile_diff():
    diff = (
        "diff --git a/a.js b/a.js\n"
        "--- a/a.js\n+++ b/a.js\n"
        "@@ -1 +1 @@\n-a\n+A\n"
        "diff --git a/b.js b/b.js\n"
        "--- a/b.js\n+++ b/b.js\n"
        "@@ -1 +1 @@\n-b\n+B\n"
    )
    result = parse_patch(diff)
    assert set(result["files_changed"]) == {"a.js", "b.js"}
    assert len(result["hunks"]) == 2
