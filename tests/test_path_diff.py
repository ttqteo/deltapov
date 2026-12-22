"""Tests for deltapov.dte.path_diff."""
from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from deltapov.dte.path_diff import (
    _FLOW_MARKER,
    TaintPath,
    diagnose_extraction,
    extract_paths_from_cpg,
    extract_property_write_paths,
    subtract_paths,
)


def _flow(*nodes: str) -> str:
    """Render one flow the way the fixed query emits it: a marker-prefixed line
    of node code joined by `` -> ``. Do not mock ``List("a -> b")`` here:
    Joern's ``.p`` never produces that format for flow queries."""
    return _FLOW_MARKER + " -> ".join(nodes)


def test_subtract_returns_only_vuln_only_paths():
    p1 = TaintPath(("source", "f1", "sink"))
    p2 = TaintPath(("source", "f2", "sink"))
    p3 = TaintPath(("source", "f3", "sink"))

    diff = subtract_paths({p1, p2}, {p2, p3})

    assert diff == {p1}


def test_subtract_empty_when_patch_covers_all():
    p1 = TaintPath(("source", "f1", "sink"))
    diff = subtract_paths({p1}, {p1})
    assert diff == set()


def test_subtract_keeps_all_when_patch_is_empty():
    paths = {TaintPath(("a", "b")), TaintPath(("c", "d"))}
    assert subtract_paths(paths, set()) == paths


def test_taint_path_is_hashable():
    p = TaintPath(("a", "b"))
    s = {p, TaintPath(("a", "b")), TaintPath(("c", "d"))}
    assert len(s) == 2  # duplicates collapsed


def test_extract_paths_calls_joern_for_each_sink():
    joern = MagicMock()
    # Joern emits one marker line per flow (fixed render).
    joern.query.side_effect = [
        _flow("source", "assign", "merge"),
        _flow("source", "bracket", "defaultsDeep"),
    ]
    paths = extract_paths_from_cpg(
        joern,
        cpg_path="dummy.bin",
        sources=["param"],
        sinks=["merge", "defaultsDeep"],
    )

    assert joern.query.call_count == 2
    assert TaintPath(("source", "assign", "merge")) in paths
    assert TaintPath(("source", "bracket", "defaultsDeep")) in paths


def test_extract_paths_handles_empty_results():
    joern = MagicMock()
    joern.query.return_value = "List()"
    paths = extract_paths_from_cpg(
        joern, cpg_path="dummy.bin", sources=["param"], sinks=["unreachable_sink"]
    )
    assert paths == set()


def test_extract_paths_skips_malformed_lines():
    joern = MagicMock()
    joern.query.return_value = "garbage output\nMore garbage\n"
    paths = extract_paths_from_cpg(
        joern, cpg_path="dummy.bin", sources=["x"], sinks=["y"]
    )
    assert paths == set()


def test_extract_paths_ignores_unmarked_lines_with_arrows():
    # Joern banners / res echoes can contain '->'; only marker lines are flows.
    # Noise without the marker must not
    # be mistaken for a path.
    joern = MagicMock()
    joern.query.return_value = (
        "Compiling...\n"
        "val res0: List[String] = noise -> not -> a -> path\n"
        + _flow("source", "real", "sink") + "\n"
    )
    paths = extract_paths_from_cpg(
        joern, cpg_path="dummy.bin", sources=["x"], sinks=["sink"]
    )
    assert paths == {TaintPath(("source", "real", "sink"))}


def test_extract_property_write_paths_finds_computed_member_assignment():
    # Proto-pollution sink is object[key]=value (a computed-member write), which
    # the named-call query misses. Verified on a real CPG: named
    # query "merge" → List(); property-write query → a flow.
    joern = MagicMock()
    joern.query.return_value = _flow("source", "object[key] = source[key]")
    paths = extract_property_write_paths(joern, cpg_path="dummy.bin", sources=["source", "object"])
    assert joern.query.call_count == 1
    # query must target an indexAccess assignment, not a named call
    sent = joern.query.call_args[0][1]
    assert "indexAccess" in sent and "assignment" in sent
    assert TaintPath(("source", "object[key] = source[key]")) in paths


def test_extract_property_write_paths_empty_sources_skips_query():
    joern = MagicMock()
    paths = extract_property_write_paths(joern, cpg_path="dummy.bin", sources=[])
    assert paths == set()
    joern.query.assert_not_called()


def test_diagnose_extraction_counts_sources_and_sinks_present_in_cpg():
    joern = MagicMock()
    # Order of calls: one query per source, then one per sink.
    joern.query.side_effect = [
        'List("opts", "opts", "opts")',  # source "opts" appears 3x as identifier
        "List()",                          # source "missing" absent
        'List("merge", "merge")',         # sink "merge" appears 2x as call
        "List()",                          # sink "exec" absent
    ]

    diag = diagnose_extraction(
        joern,
        cpg_path="dummy.bin",
        sources=["opts", "missing"],
        sinks=["merge", "exec"],
    )

    assert diag["sources_in_cpg"] == {"opts": 3, "missing": 0}
    assert diag["sinks_in_cpg"] == {"merge": 2, "exec": 0}
    assert joern.query.call_count == 4


def test_diagnose_extraction_records_timeout_as_sentinel():
    import subprocess
    joern = MagicMock()
    joern.query.side_effect = subprocess.TimeoutExpired(cmd="joern", timeout=10)

    diag = diagnose_extraction(
        joern, cpg_path="dummy.bin", sources=["x"], sinks=["y"]
    )

    assert diag["sources_in_cpg"]["x"] == -1
    assert diag["sinks_in_cpg"]["y"] == -1
