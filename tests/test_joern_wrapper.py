"""Tests for deltapov.dte.joern_wrapper.

Unit tests use a mocked subprocess so they don't require Joern to be installed.
Integration tests (marked) hit real Joern and are skipped if `joern` is missing.
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from deltapov.dte.joern_wrapper import JoernCLI, JoernError

JOERN_AVAILABLE = shutil.which("joern") is not None


def _completed(stdout: str = "", stderr: str = "", returncode: int = 0) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


def test_parse_calls_joern_parse_subprocess(tmp_path):
    src = tmp_path / "sample.js"
    src.write_text("function foo(){}")
    out = tmp_path / "cpg.bin"

    with patch("deltapov.dte.joern_wrapper.subprocess.run") as run:
        run.return_value = _completed(stdout="", stderr="")
        # Mimic Joern's behavior: it actually creates the output file. The wrapper
        # should not invent the file, only return the path. So we touch it to simulate.
        def side_effect(cmd, *a, **kw):
            out.touch()
            return _completed()
        run.side_effect = side_effect

        cli = JoernCLI()
        result = cli.parse(src, out)

    assert result == out
    args = run.call_args.args[0]
    assert args[0].endswith("joern-parse")
    assert str(src) in args
    assert str(out) in args


def test_parse_raises_on_failure(tmp_path):
    src = tmp_path / "broken.js"
    src.write_text("function (")  # malformed
    out = tmp_path / "cpg.bin"

    with patch("deltapov.dte.joern_wrapper.subprocess.run") as run:
        run.return_value = _completed(stderr="parse error", returncode=1)
        cli = JoernCLI()
        with pytest.raises(JoernError) as exc:
            cli.parse(src, out)
    assert "parse error" in str(exc.value)


def test_query_runs_script_with_imported_cpg(tmp_path):
    cpg = tmp_path / "cpg.bin"
    cpg.touch()

    captured = {}

    def _fake_run(args, **kwargs):
        # Read the script file before the wrapper deletes it in finally.
        script_path = args[args.index("--script") + 1]
        from pathlib import Path as _P
        captured["script"] = _P(script_path).read_text(encoding="utf-8")
        captured["args"] = args
        return _completed(stdout="result line\n")

    with patch("deltapov.dte.joern_wrapper.subprocess.run", side_effect=_fake_run):
        cli = JoernCLI()
        out = cli.query(cpg, "cpg.method.name.l")

    args = captured["args"]
    assert args[0].endswith("joern")
    assert "--script" in args
    script_text = captured["script"]
    assert "importCpg" in script_text
    assert str(cpg) in script_text
    assert "cpg.method.name.l" in script_text
    assert "result line" in out


@pytest.mark.skipif(not JOERN_AVAILABLE, reason="joern CLI not installed")
def test_integration_parse_query_simple_js(tmp_path):
    """Real Joern roundtrip on a tiny JS file. Skipped if Joern missing."""
    src = tmp_path / "sample.js"
    src.write_text("function alpha(x){ return x + 1; }\n")
    cpg = tmp_path / "cpg.bin"
    cli = JoernCLI()
    cli.parse(src, cpg)
    assert cpg.exists()
    out = cli.query(cpg, "cpg.method.name.l")
    assert "alpha" in out
