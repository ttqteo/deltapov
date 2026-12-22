"""Path traversal (CWE-22), PBT backend: generator unit tests (no Docker).

build_generator_spec maps the patch sanitizer Δ to a bypass-segment bias;
build_replay_pov renders a deterministic file-read PoV.
The harness property and the real-server run are tested in test_pbt_pathtrav_server.py.
"""
from deltapov.dte.taint_signature import TaintSignature
from deltapov.synthesis.strategies.path_traversal import PathTraversalStrategy


def _sig(delta):
    return TaintSignature(cve_id="CVE-X", cwe="CWE-22", package="hostr", delta=delta)


def test_spec_single_replace_family():
    # single-pass replace("..","") (no loop) -> bias toward >=2 '..' pairs
    spec = PathTraversalStrategy().build_generator_spec(
        _sig(["clean = path.replace('..', '')"]))
    assert spec["bypass_family"] == "single_replace"
    assert "....//" in spec["segment_domain"]
    assert spec["property_id"] == "path_traversal_escape"
    assert spec["target"] == {"package": "hostr"}


def test_spec_prefix_check_family():
    spec = PathTraversalStrategy().build_generator_spec(
        _sig(["if (!p.startsWith('/safe/')) throw new Error()"]))
    assert spec["bypass_family"] == "prefix_check"
    assert spec["segment_domain"] == ["/safe/../../"]


def test_spec_generic_when_no_known_sanitizer():
    spec = PathTraversalStrategy().build_generator_spec(_sig(["// no guard"]))
    assert spec["bypass_family"] == "generic"
    assert "../" in spec["segment_domain"]


def test_spec_deterministic():
    s = PathTraversalStrategy()
    sig = _sig(["clean = path.replace('..', '')"])
    assert s.build_generator_spec(sig) == s.build_generator_spec(sig)


def test_spec_carries_introspection_api():
    spec = PathTraversalStrategy().build_generator_spec(
        _sig(["x"]), introspection={"api": "readFileSync", "version": "2.0.0"})
    assert spec["target"]["api"] == "readFileSync"
    assert spec["target"]["version"] == "2.0.0"


def test_build_replay_pov_reads_path_and_checks_marker():
    spec = {"cwe": "CWE-22", "target": {"package": "hostr", "api": "serve"},
            "marker": "root:"}
    pov = PathTraversalStrategy().build_replay_pov(
        spec, {"path": "../../../../etc/passwd"})
    assert 'require("hostr")' in pov
    assert 'mod["serve"]' in pov
    assert "../../../../etc/passwd" in pov
    assert '"root:"' in pov
    assert "DELTAPOV_TRIGGERED" in pov
