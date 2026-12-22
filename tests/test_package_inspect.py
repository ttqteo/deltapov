"""Tests for package_inspect.inspect_package.

Mocks subprocess so we don't actually drive Docker. Verifies the parser
extracts package.json fields and README excerpt from the envelope-formatted
shell output.
"""
from __future__ import annotations

from unittest.mock import MagicMock, patch

from deltapov.validator.package_inspect import detect_shape, inspect_package


def _envelope_output(pkg_json: str = "", readme: str = "") -> str:
    parts = []
    if pkg_json:
        parts.append("__PKGJSON_START__\n" + pkg_json + "\n__PKGJSON_END__")
    if readme:
        parts.append("__README_START__\n" + readme + "\n__README_END__")
    return "\n".join(parts) + "\n"


def test_parses_package_json_fields():
    pkg_json = (
        '{"name":"lodash","version":"4.17.20",'
        '"main":"./lodash.js","description":"Lodash modular utilities.",'
        '"keywords":["util"]}'
    )
    out = _envelope_output(pkg_json=pkg_json)
    with patch("deltapov.validator.package_inspect.subprocess.run",
               return_value=MagicMock(stdout=out, stderr="", returncode=0)):
        info = inspect_package("deltapov-sandbox:lodash-4.17.20", "lodash")

    assert info is not None
    assert info.version == "4.17.20"
    assert info.main == "./lodash.js"
    assert info.description.startswith("Lodash")
    assert "util" in info.keywords


def test_parses_readme_excerpt():
    out = _envelope_output(readme="# lodash\n\nA modern JavaScript utility library.")
    with patch("deltapov.validator.package_inspect.subprocess.run",
               return_value=MagicMock(stdout=out, stderr="", returncode=0)):
        info = inspect_package("img:tag", "lodash")

    assert info is not None
    assert "modern JavaScript" in info.readme_excerpt


def test_returns_none_on_docker_failure():
    with patch("deltapov.validator.package_inspect.subprocess.run",
               return_value=MagicMock(stdout="", stderr="Error: pull access denied", returncode=125)):
        info = inspect_package("img:tag", "lodash")
    assert info is None


def test_handles_missing_package_json_gracefully():
    """Some scoped/native packages publish without a discoverable main entry."""
    with patch("deltapov.validator.package_inspect.subprocess.run",
               return_value=MagicMock(stdout="\n", stderr="", returncode=0)):
        info = inspect_package("img:tag", "lodash")
    assert info is not None  # still returns an empty PackageIntrospection
    assert info.package == "lodash"
    assert info.version is None


def test_to_dict_serialises_cleanly():
    pkg_json = '{"name":"x","version":"1.0.0","main":"index.js"}'
    out = _envelope_output(pkg_json=pkg_json, readme="hello")
    with patch("deltapov.validator.package_inspect.subprocess.run",
               return_value=MagicMock(stdout=out, stderr="", returncode=0)):
        info = inspect_package("img:tag", "x")
    blob = info.to_dict()
    assert blob["package"] == "x"
    assert blob["version"] == "1.0.0"
    assert blob["readme_excerpt"] == "hello"
    # bin + shape must round-trip through to_dict
    assert "bin" in blob
    assert "shape" in blob


# detect_shape signal coverage.

def test_detect_shape_bin_only_no_main_is_cli():
    # bin alone, no library main published → pure CLI package
    assert detect_shape({"bin": "./bin/hostr"}) == "cli"
    assert detect_shape({"bin": {"hostr": "./bin/hostr"}}) == "cli"


def test_detect_shape_main_in_bin_dir_is_cli():
    # hostr@2.0.0 actually publishes ``"main": "./bin/hostr"`` with no
    # ``bin`` field — the main-path heuristic catches this.
    assert detect_shape({"main": "./bin/hostr"}) == "cli"
    assert detect_shape({"main": "bin/server.js"}) == "cli"


def test_detect_shape_dual_mode_prefers_library():
    # CVE-2018-3733 regression guard: crud-file-server@0.7.0 publishes BOTH
    # ``main: "./crud-file-server.js"`` (library entry exporting handleRequest)
    # AND ``bin: {...}`` (CLI). Prior rule flagged it CLI and broke the
    # passing library-template PoV.
    assert detect_shape({
        "main": "./crud-file-server.js",
        "bin": {"crud-file-server": "./bin/crud-file-server"},
        "keywords": ["static", "file", "fs", "http"],
    }) == "library"


def test_detect_shape_cli_keyword_only_when_no_main():
    # Keyword signal only fires when there's no library main published.
    # A package with main=index.js but ``webserver`` keyword is still a
    # library (e.g. middleware that mentions it serves HTTP).
    assert detect_shape({"main": "index.js", "keywords": ["webserver"]}) == "library"
    # No main + cli keyword → cli
    assert detect_shape({"keywords": ["cli"]}) == "cli"


def test_detect_shape_default_is_library():
    assert detect_shape({"main": "./lodash.js", "keywords": ["util"]}) == "library"
    assert detect_shape({"main": "index.js"}) == "library"
    assert detect_shape({}) == "library"


def test_detect_shape_populated_on_real_pkg_json():
    pkg_json = '{"main":"./bin/hostr","keywords":["http","webserver","cli"]}'
    out = _envelope_output(pkg_json=pkg_json)
    with patch("deltapov.validator.package_inspect.subprocess.run",
               return_value=MagicMock(stdout=out, stderr="", returncode=0)):
        info = inspect_package("img:tag", "hostr")
    assert info.shape == "cli"
