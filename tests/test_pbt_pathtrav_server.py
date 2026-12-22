"""PathTraversal http_server call-shape — generic server-harness.

Two layers:
- Unit: ``build_generator_spec`` threads ``call_shape``/``start``/``num_runs``
  from introspection into the PBT spec (no node needed).
- Mechanism e2e: render the REAL harness and run it under ``node`` against the
  built-in stand-in vulnerable static server. Proves the harness starts a real
  listening HTTP server, drives it with fast-check over real HTTP round-trips,
  and finds + shrinks a traversal witness that leaks a real on-disk file.
  Skipped when node (or fast-check) is unavailable — no Docker required.
"""
from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from deltapov.dte.taint_signature import TaintSignature
from deltapov.synthesis.pbt_generator import PBTGenerator, _HARNESS_PATH
from deltapov.synthesis.strategies.path_traversal import PathTraversalStrategy


def _sig():
    return TaintSignature(cve_id="CVE-TEST-PT", cwe="CWE-22", package="hostr")


# ---- unit: spec wiring ------------------------------------------------------


def test_spec_threads_http_server_call_shape():
    spec = PathTraversalStrategy().build_generator_spec(
        _sig(),
        introspection={"call_shape": "http_server", "version": "2.0.0",
                       "start": {"api": "start", "options": {"port": 0}},
                       "num_runs": 200},
    )
    assert spec["call_shape"] == "http_server"
    assert spec["target"]["call_shape"] == "http_server"
    assert spec["start"] == {"api": "start", "options": {"port": 0}}
    assert spec["numRuns"] == 200


def test_spec_default_has_no_call_shape():
    spec = PathTraversalStrategy().build_generator_spec(_sig())
    assert "call_shape" not in spec  # direct-call shapes leave it unset


def test_replay_pov_http_server_shape_starts_server():
    strat = PathTraversalStrategy()
    spec = strat.build_generator_spec(
        _sig(), introspection={"call_shape": "http_server"})
    pov = strat.build_replay_pov(spec, {"path": "../../../../etc/passwd"})
    assert "net.Server.prototype.listen" in pov   # server-start hook
    assert "http.get" in pov
    assert "../../../../etc/passwd" in pov


# ---- mechanism e2e: real node + real HTTP server ---------------------------


_NODE = shutil.which("node")


def _fast_check_available() -> bool:
    if _NODE is None:
        return False
    nm = _HARNESS_PATH.parent / "node_modules" / "fast-check"
    return nm.exists()


requires_node = pytest.mark.skipif(
    not _fast_check_available(),
    reason="needs node + fast-check in harness/node_modules",
)


@requires_node
def test_http_server_harness_finds_and_shrinks_witness(tmp_path):
    """Stand-in vulnerable static server: the harness must escape the served
    root over HTTP and leak the planted secret, shrinking to a minimal path."""
    spec = {
        "cwe": "CWE-22", "call_shape": "http_server",
        "target": {"package": "__standin_server__", "call_shape": "http_server"},
        "segment_domain": ["../", "..\\"],
        "bias": {"bypass": 3, "random": 1}, "max_depth": 8, "path_prefix": "",
        "target_file": "etc/passwd", "marker": "root:", "seed": 8821345,
        "numRuns": 300,
    }
    harness_js = PBTGenerator().render_harness(spec)
    hdir = _HARNESS_PATH.parent
    tmp = hdir / "_tmp_pt_server_test.js"
    tmp.write_text(harness_js, encoding="utf-8")
    try:
        proc = subprocess.run([_NODE, tmp.name], cwd=str(hdir),
                              capture_output=True, text=True, timeout=60)
    finally:
        tmp.unlink(missing_ok=True)

    line = next((l for l in proc.stdout.splitlines()
                 if l.startswith("DELTAPOV_PBT ")), None)
    assert line is not None, f"no result line. stderr={proc.stderr[:500]}"
    result = json.loads(line[len("DELTAPOV_PBT "):])
    assert result["found"] is True
    assert result["call_shape"] == "http_server"
    # The shrunk witness is a genuine escaping path leaking the secret.
    assert ".." in result["witness"]["path"]
    assert "secret.txt" in result["witness"]["path"]


@requires_node
def test_http_server_harness_deterministic_same_seed(tmp_path):
    """Same seed → byte-identical witness (the PBT-determinism claim)."""
    spec = {
        "cwe": "CWE-22", "call_shape": "http_server",
        "target": {"package": "__standin_server__", "call_shape": "http_server"},
        "segment_domain": ["../"], "bias": {"bypass": 3, "random": 1},
        "max_depth": 8, "path_prefix": "", "marker": "root:", "seed": 4242,
        "numRuns": 200,
    }
    hdir = _HARNESS_PATH.parent
    outs = []
    for i in range(2):
        tmp = hdir / f"_tmp_pt_det_{i}.js"
        tmp.write_text(PBTGenerator().render_harness(spec), encoding="utf-8")
        try:
            proc = subprocess.run([_NODE, tmp.name], cwd=str(hdir),
                                  capture_output=True, text=True, timeout=60)
        finally:
            tmp.unlink(missing_ok=True)
        line = next(l for l in proc.stdout.splitlines()
                    if l.startswith("DELTAPOV_PBT "))
        outs.append(json.loads(line[len("DELTAPOV_PBT "):])["witness"]["path"])
    assert outs[0] == outs[1]
