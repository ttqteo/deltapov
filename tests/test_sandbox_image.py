"""Unit tests for sandbox_image.build_sandbox_image.

The helper builds a per-package Docker image (``deltapov-sandbox:<pkg>-<ver>``)
that bakes ``npm install <pkg>@<ver>`` into the layers, so the runtime
``DockerRunner`` can stay on ``network_mode=none``. We mock subprocess so the
tests don't actually drive Docker.
"""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from deltapov.validator.sandbox_image import (
    SandboxBuildError,
    build_sandbox_image,
    sandbox_image_tag,
)


def test_sandbox_image_tag_is_deterministic():
    assert sandbox_image_tag("lodash", "4.17.20") == "deltapov-sandbox:lodash-4.17.20"
    # Slashes / scopes get sanitised so docker accepts the tag
    assert sandbox_image_tag("@org/pkg", "1.0.0") == "deltapov-sandbox:org-pkg-1.0.0"


def test_build_skips_when_image_already_exists(tmp_path):
    """Idempotency: a second call with the same package/version is a no-op."""
    with patch("deltapov.validator.sandbox_image.subprocess.run") as run:
        # First call: docker images -q returns existing tag → skip build
        run.return_value = MagicMock(stdout="abc123\n", returncode=0)
        tag = build_sandbox_image("lodash", "4.17.20", dockerfile=tmp_path / "df")

    assert tag == "deltapov-sandbox:lodash-4.17.20"
    # Only the existence-check ran; no `docker build` invocation
    cmds = [c.args[0] for c in run.call_args_list]
    assert all("build" not in cmd for cmd in cmds)


def test_build_invokes_docker_build_with_args(tmp_path):
    df = tmp_path / "Dockerfile.sandbox"
    df.write_text("FROM scratch\n")  # contents irrelevant — subprocess is mocked

    def _run(args, **_kw):
        if args[:3] == ["docker", "images", "-q"]:
            return MagicMock(stdout="", returncode=0)  # not present
        if args[:2] == ["docker", "build"]:
            return MagicMock(stdout="", stderr="", returncode=0)
        raise AssertionError(f"unexpected docker call: {args}")

    with patch("deltapov.validator.sandbox_image.subprocess.run", side_effect=_run) as run:
        tag = build_sandbox_image("lodash", "4.17.20", dockerfile=df)

    assert tag == "deltapov-sandbox:lodash-4.17.20"
    build_call = next(c for c in run.call_args_list if c.args[0][:2] == ["docker", "build"])
    args = build_call.args[0]
    assert "--build-arg" in args
    # Both build args present
    bargs = [args[i + 1] for i, a in enumerate(args) if a == "--build-arg"]
    assert "PACKAGE=lodash" in bargs
    assert "VERSION=4.17.20" in bargs
    assert "-t" in args and "deltapov-sandbox:lodash-4.17.20" in args
    assert "-f" in args and str(df) in args


def test_build_raises_on_docker_failure(tmp_path):
    df = tmp_path / "Dockerfile.sandbox"
    df.write_text("FROM scratch\n")

    def _run(args, **_kw):
        if args[:3] == ["docker", "images", "-q"]:
            return MagicMock(stdout="", returncode=0)
        return MagicMock(
            stdout="", stderr="npm ERR! 404 not found", returncode=1,
        )

    with patch("deltapov.validator.sandbox_image.subprocess.run", side_effect=_run):
        with pytest.raises(SandboxBuildError) as exc:
            build_sandbox_image("nonexistent-pkg", "0.0.1", dockerfile=df)

    assert "npm ERR" in str(exc.value) or "exit=1" in str(exc.value)


def test_build_missing_dockerfile_raises(tmp_path):
    with patch("deltapov.validator.sandbox_image.subprocess.run") as run:
        run.return_value = MagicMock(stdout="", returncode=0)
        with pytest.raises(SandboxBuildError) as exc:
            build_sandbox_image("lodash", "4.17.20", dockerfile=tmp_path / "missing")

    assert "dockerfile" in str(exc.value).lower()
