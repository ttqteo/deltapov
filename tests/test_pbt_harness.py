import json
import shutil
import subprocess
from pathlib import Path

import pytest

from deltapov.synthesis.pbt_generator import PBTGenerator

HARNESS_DIR = Path(__file__).resolve().parents[1] / "deltapov" / "harness"

requires_node = pytest.mark.skipif(
    shutil.which("node") is None or not (HARNESS_DIR / "node_modules").exists(),
    reason="node + harness node_modules required (run `npm install` in harness/)",
)

_STANDIN_SPEC = {
    "cwe": "CWE-1321",
    "key_domain": ["__proto__", "constructor"],
    "bias": {"delta_keys": 3, "random": 1},
    "value_domain": "string",
    "depth": 2,
    "property_id": "proto_pollution_invariant",
    "target": {"package": "__standin__"},
    "seed": 8821345,
}


def _run_harness(spec: dict) -> dict:
    script = PBTGenerator().render_harness(spec)
    proc = subprocess.run(
        ["node", "-e", script],
        cwd=HARNESS_DIR,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    lines = [l for l in proc.stdout.splitlines() if l.startswith("DELTAPOV_PBT ")]
    assert lines, f"no result line in: {proc.stdout!r}"
    return json.loads(lines[0][len("DELTAPOV_PBT ") :])


@requires_node
def test_harness_finds_and_shrinks_witness():
    res = _run_harness(_STANDIN_SPEC)
    assert res["found"] is True
    assert res["witness"]["key"] in _STANDIN_SPEC["key_domain"]
    assert res["numShrinks"] >= 0


@requires_node
def test_harness_deterministic_same_seed():
    a = _run_harness(_STANDIN_SPEC)
    b = _run_harness(_STANDIN_SPEC)
    assert a["witness"] == b["witness"]


# ---- Rule 2 path-traversal (CWE-22) stand-in: bypass segments escape a
#      single-pass replace("..","") sanitizer to read a planted secret. ----
_PT_STANDIN_SPEC = {
    "cwe": "CWE-22",
    "segment_domain": ["....//", "......///", "....", "......"],
    "bias": {"bypass": 3, "random": 1},
    "max_depth": 8,
    "target_file": "etc/passwd",
    "marker": "root:",
    "property_id": "path_traversal_escape",
    "target": {"package": "__standin__"},
    "seed": 8821345,
}


@requires_node
def test_harness_path_traversal_escape_witness():
    res = _run_harness(_PT_STANDIN_SPEC)
    assert res["found"] is True
    # the escaping path must carry a bypass segment (>=2 '..' so one survives)
    assert ".." in res["witness"]["path"]


@requires_node
def test_harness_path_traversal_deterministic():
    a = _run_harness(_PT_STANDIN_SPEC)
    b = _run_harness(_PT_STANDIN_SPEC)
    assert a["witness"] == b["witness"]


# ---- Rule 3 command-injection (CWE-78) stand-in: a metachar NOT in the patch
#      blacklist injects a marker command (simulated POSIX shell). ----
_CMD_STANDIN_SPEC = {
    "cwe": "CWE-78",
    "metachar_domain": ["`", "$(", "\n"],      # dns-sync blocks [;&|] -> these survive
    "blocked_metachars": [";", "|", "&"],
    "bias": {"metachar": 3, "random": 1},
    "sub_case": "A_metachar_swap",
    "property_id": "command_injection_exec",
    "target": {"package": "__standin__"},
    "seed": 8821345,
}


@requires_node
def test_harness_command_injection_witness():
    res = _run_harness(_CMD_STANDIN_SPEC)
    assert res["found"] is True
    # the injecting metachar must be one the patch did NOT block
    assert res["witness"]["metachar"] in _CMD_STANDIN_SPEC["metachar_domain"]


@requires_node
def test_harness_command_injection_deterministic():
    a = _run_harness(_CMD_STANDIN_SPEC)
    b = _run_harness(_CMD_STANDIN_SPEC)
    assert a["witness"] == b["witness"]
