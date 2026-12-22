"""REFLECT call-shape proposer — agency arm (rule + llm), and harness handler-mode.

Unit: propose_start over runtime export descriptors (no network).
e2e (node, no Docker): the harness handler-mode wraps a (req,res) handler export
in its own server and a traversal path leaks a planted secret over real HTTP.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import textwrap

import pytest

from deltapov.synthesis.reflect_callshape import propose_start, rule_propose, llm_propose
from deltapov.synthesis.pbt_generator import PBTGenerator, _HARNESS_PATH


# ---- RULE arm (deterministic heuristic) ------------------------------------


def test_rule_picks_named_handler_export():
    # crud-file-server-like shape: an object exporting handleRequest(req,res).
    exports = {"type": "object", "keys": [
        {"name": "handleRequest", "type": "function", "arity": 2},
        {"name": "version", "type": "string", "arity": None},
    ]}
    assert rule_propose(exports) == {"mode": "handler", "handler": "handleRequest"}


def test_rule_module_is_handler_function():
    exports = {"type": "function", "arity": 2}
    assert rule_propose(exports) == {"mode": "handler"}


def test_rule_picks_start_function_when_no_handler():
    exports = {"type": "object", "keys": [
        {"name": "startServer", "type": "function", "arity": 0},
        {"name": "config", "type": "object", "arity": None},
    ]}
    out = rule_propose(exports)
    assert out["api"] == "startServer"
    assert out["options"]["serve_static"] is True  # serve-config attached


def test_rule_prefers_handler_arity_over_unrelated_fn():
    exports = {"type": "object", "keys": [
        {"name": "doThing", "type": "function", "arity": 2},  # 2-arg, no name match
        {"name": "x", "type": "number", "arity": None},
    ]}
    assert rule_propose(exports) == {"mode": "handler", "handler": "doThing"}


def test_rule_factory_for_bare_low_arity_function():
    # node-simple-router shape: require(pkg) -> factory(opts) -> (req,res) handler.
    out = rule_propose({"type": "function", "arity": 1})
    assert out["mode"] == "factory"
    # serve-config attached (sentinel root + flags) so the produced server serves OUR dir.
    from deltapov.synthesis.reflect_callshape import SERVE_ROOT_SENTINEL
    assert out["options"]["static_route"] == SERVE_ROOT_SENTINEL
    assert out["options"]["serve_static"] is True


def test_rule_none_for_high_arity_handler():
    # crud-file-server: handleRequest has arity 6 (needs a path arg) — NOT a clean
    # (req,res) handler. Rule must NOT mis-wrap it; leave to the LLM arm.
    exports = {"type": "object", "keys": [
        {"name": "handleRequest", "type": "function", "arity": 6}]}
    assert rule_propose(exports) is None


def test_rule_none_when_no_callable():
    assert rule_propose({"type": "object", "keys": [
        {"name": "version", "type": "string", "arity": None}]}) is None
    assert rule_propose({}) is None


# ---- LLM arm (ablatable agency, mocked) ------------------------------------


def test_llm_parses_handler_proposal():
    exports = {"type": "object", "keys": [
        {"name": "serveIt", "type": "function", "arity": 2}]}
    llm = lambda prompt: 'sure: {"mode":"handler","handler":"serveIt"}'
    assert llm_propose(exports, llm) == {"mode": "handler", "handler": "serveIt"}


def test_llm_falls_back_to_rule_via_propose_start():
    exports = {"type": "object", "keys": [
        {"name": "handleRequest", "type": "function", "arity": 2}]}
    # LLM yields garbage -> propose_start("llm") falls back to the rule heuristic.
    out = propose_start(exports, reflector="llm", llm=lambda p: "no idea")
    assert out == {"mode": "handler", "handler": "handleRequest"}


def test_llm_strips_unknown_keys():
    exports = {"type": "object", "keys": [{"name": "h", "type": "function", "arity": 2}]}
    llm = lambda p: '{"mode":"handler","handler":"h","danger":"rm -rf"}'
    assert propose_start(exports, reflector="llm", llm=llm) == {"mode": "handler", "handler": "h"}


def test_llm_proposes_apply_from_param_names():
    # crud-file-server: handleRequest(vpath, path, req, res, readOnly, logHeadRequests).
    # Only the LLM (reading param NAMES) can map positional args; rule declines arity-6.
    exports = {"type": "object", "keys": [{
        "name": "handleRequest", "type": "function", "arity": 6,
        "params": ["vpath", "path", "req", "res", "readOnly", "logHeadRequests"]}]}
    assert rule_propose(exports) is None  # rule can't (arity-only)
    llm = lambda p: ('{"mode":"apply","export":"handleRequest",'
                     '"args":["","__DELTAPOV_SERVE_ROOT__","__REQ__","__RES__",true,false]}')
    out = propose_start(exports, reflector="llm", llm=llm)
    assert out == {"mode": "apply", "export": "handleRequest",
                   "args": ["", "__DELTAPOV_SERVE_ROOT__", "__REQ__", "__RES__", True, False]}


def test_llm_apply_rejects_nonscalar_args():
    exports = {"type": "object", "keys": [{"name": "h", "type": "function", "arity": 3,
                                           "params": ["a", "req", "res"]}]}
    llm = lambda p: '{"mode":"apply","export":"h","args":[{"nested":1},"__REQ__","__RES__"]}'
    assert propose_start(exports, reflector="llm", llm=llm) is None  # bad args -> rule fallback (None here)


def test_unknown_reflector_raises():
    with pytest.raises(ValueError):
        propose_start({"type": "object", "keys": []}, reflector="bogus")


# --- LLM proposal cache: replay the SAME call-shape with NO further LLM call.
# Without the cache a re-run could get a different answer from the model, and the
# recorded result could not be reproduced.

def _boom(prompt):
    raise AssertionError("LLM called on a cache hit — replayability broken")


def test_llm_propose_caches_and_replays_without_llm(tmp_path):
    exports = {"type": "object", "keys": [
        {"name": "serveIt", "type": "function", "arity": 2}]}
    cache = tmp_path / "callshape.json"
    calls = []
    llm = lambda p: calls.append(p) or '{"mode":"handler","handler":"serveIt"}'
    out1 = llm_propose(exports, llm, cache_path=cache)
    assert out1 == {"mode": "handler", "handler": "serveIt"}
    assert cache.exists() and len(calls) == 1
    # replay: a NEW call over the SAME cache must not touch the llm
    out2 = llm_propose(exports, _boom, cache_path=cache)
    assert out2 == out1


def test_llm_propose_caches_empty_as_replayable_none(tmp_path):
    # "model gave nothing" must also be cached (as {}) and replay as None with no
    # second call — mirrors dotpath_reflect, so a null proposal is replayable too.
    exports = {"type": "object", "keys": [{"name": "x", "type": "function", "arity": 9}]}
    cache = tmp_path / "empty.json"
    assert llm_propose(exports, lambda p: "no json here", cache_path=cache) is None
    assert cache.exists()
    assert llm_propose(exports, _boom, cache_path=cache) is None


def test_propose_start_threads_cache_path(tmp_path):
    exports = {"type": "object", "keys": [{"name": "h", "type": "function", "arity": 2}]}
    cache = tmp_path / "ps.json"
    calls = []
    llm = lambda p: calls.append(p) or '{"mode":"handler","handler":"h"}'
    a = propose_start(exports, reflector="llm", llm=llm, cache_path=cache)
    b = propose_start(exports, reflector="llm", llm=_boom, cache_path=cache)
    assert a == b == {"mode": "handler", "handler": "h"} and len(calls) == 1


# ---- harness handler-mode e2e (real node, no Docker) -----------------------


_NODE = shutil.which("node")
_HAS_FC = _NODE is not None and (_HARNESS_PATH.parent / "node_modules" / "fast-check").exists()
requires_node = pytest.mark.skipif(not _HAS_FC, reason="needs node + fast-check")


@requires_node
def test_harness_handler_mode_leaks_via_wrapped_server(tmp_path):
    """A package that ONLY exports a (req,res) handler (never binds) is started
    by the harness via start.mode='handler', and a traversal leaks the secret."""
    # Fake handler-shape package: serves files from a private dir; plants a
    # secret one level above it. Vulnerable join (no traversal guard).
    pkgdir = tmp_path / "node_modules" / "fake-handler-pkg"
    pkgdir.mkdir(parents=True)
    (pkgdir / "package.json").write_text(
        json.dumps({"name": "fake-handler-pkg", "version": "1.0.0", "main": "index.js"}),
        encoding="utf-8")
    (pkgdir / "index.js").write_text(textwrap.dedent("""\
        const fs = require('fs'), os = require('os'), path = require('path');
        const serveDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fhp_')) + '/pub';
        fs.mkdirSync(serveDir);
        fs.writeFileSync(path.join(serveDir, 'index.html'), 'ok');
        fs.writeFileSync(path.join(serveDir, '..', 'leak.txt'), 'HANDLER_LEAK_MARKER');
        // Only a request handler — NO listen(). The harness must wrap it.
        module.exports.handleRequest = function (req, res) {
          let p; try { p = decodeURIComponent(req.url.split('?')[0]); } catch (e) { p = req.url; }
          try { res.end(fs.readFileSync(path.join(serveDir, p))); }
          catch (e) { res.statusCode = 404; res.end('nf'); }
        };
    """), encoding="utf-8")

    spec = {
        "cwe": "CWE-22", "call_shape": "http_server",
        "target": {"package": "fake-handler-pkg", "call_shape": "http_server"},
        "segment_domain": ["../"], "bias": {"bypass": 3, "random": 1},
        "max_depth": 6, "path_prefix": "",
        "target_file": "leak.txt", "marker": "HANDLER_LEAK_MARKER",
        "seed": 4242, "numRuns": 200,
        "start": {"mode": "handler", "handler": "handleRequest"},  # what REFLECT proposes
    }
    hdir = _HARNESS_PATH.parent
    tmp = hdir / "_tmp_handler_test.js"
    tmp.write_text(PBTGenerator().render_harness(spec), encoding="utf-8")
    env = {"NODE_PATH": str(tmp_path / "node_modules")}
    import os as _os
    full_env = {**_os.environ, **env}
    try:
        proc = subprocess.run([_NODE, tmp.name], cwd=str(hdir), env=full_env,
                              capture_output=True, text=True, timeout=60)
    finally:
        tmp.unlink(missing_ok=True)

    line = next((l for l in proc.stdout.splitlines()
                 if l.startswith("DELTAPOV_PBT ")), None)
    assert line is not None, f"no result. stderr={proc.stderr[:600]}"
    result = json.loads(line[len("DELTAPOV_PBT "):])
    assert result["found"] is True, f"handler-mode did not leak: {result}"
    assert "leak.txt" in result["witness"]["path"]


@requires_node
def test_harness_apply_mode_bound_handler(tmp_path):
    """A package whose handler has (req,res) AMONG other args is started via
    start.mode='apply' with a positional template, and a traversal leaks."""
    pkgdir = tmp_path / "node_modules" / "fake-apply-pkg"
    pkgdir.mkdir(parents=True)
    (pkgdir / "package.json").write_text(
        json.dumps({"name": "fake-apply-pkg", "version": "1.0.0", "main": "index.js"}),
        encoding="utf-8")
    # handleRequest(vpath, root, req, res) — req/res are args 3,4; root is a dir arg.
    (pkgdir / "index.js").write_text(textwrap.dedent("""\
        const fs = require('fs'), path = require('path');
        module.exports.handleRequest = function (vpath, root, req, res) {
          let p; try { p = decodeURIComponent(req.url.split('?')[0]); } catch (e) { p = req.url; }
          try { res.end(fs.readFileSync(path.join(root, p))); }
          catch (e) { res.statusCode = 404; res.end('nf'); }
        };
    """), encoding="utf-8")
    # plant a secret reachable by traversal from a served root we pass via __SERVE_ROOT__
    import os as _os
    served = tmp_path / "served"
    (served / "pub").mkdir(parents=True)
    # serve root = served/pub; secret one level ABOVE it so '../leak.txt' escapes.
    (served / "leak.txt").write_text("APPLY_LEAK_MARKER", encoding="utf-8")

    spec = {
        "cwe": "CWE-22", "call_shape": "http_server",
        "target": {"package": "fake-apply-pkg", "call_shape": "http_server"},
        "segment_domain": ["../"], "bias": {"bypass": 3, "random": 1},
        "max_depth": 6, "path_prefix": "",
        "target_file": "leak.txt", "marker": "APPLY_LEAK_MARKER",
        "seed": 4242, "numRuns": 200,
        # what the LLM arm proposes for handleRequest(vpath, root, req, res):
        "start": {"mode": "apply", "export": "handleRequest",
                  "args": ["", str(served / "pub"), "__REQ__", "__RES__"]},
    }
    hdir = _HARNESS_PATH.parent
    tmp = hdir / "_tmp_apply_test.js"
    tmp.write_text(PBTGenerator().render_harness(spec), encoding="utf-8")
    full_env = {**_os.environ, "NODE_PATH": str(tmp_path / "node_modules")}
    try:
        proc = subprocess.run([_NODE, tmp.name], cwd=str(hdir), env=full_env,
                              capture_output=True, text=True, timeout=60)
    finally:
        tmp.unlink(missing_ok=True)
    line = next((l for l in proc.stdout.splitlines()
                 if l.startswith("DELTAPOV_PBT ")), None)
    assert line is not None, f"no result. stderr={proc.stderr[:600]}"
    result = json.loads(line[len("DELTAPOV_PBT "):])
    assert result["found"] is True, f"apply-mode did not leak: {result}"
