"""Per-package sandbox image builder.

Builds ``deltapov-sandbox:<pkg>-<ver>`` from ``Dockerfile.sandbox``, baking
``npm install <pkg>@<ver>`` into the image so the runtime ``DockerRunner``
can stay on ``network_mode=none``.

Idempotent: a second call for the same (package, version) is a cheap
``docker images -q`` check; the heavy build only happens once per pair.
"""
from __future__ import annotations

import logging
import re
import subprocess
from pathlib import Path
from typing import Optional


log = logging.getLogger(__name__)


class SandboxBuildError(RuntimeError):
    """Raised when the per-package image cannot be built (npm failure, missing
    Dockerfile, docker daemon unreachable, etc.)."""


_TAG_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")


def sandbox_image_tag(package: str, version: str) -> str:
    """Map ``(package, version)`` to a Docker-tag-safe image name.

    Docker tags can't contain ``/`` or ``@`` so we sanitise scoped npm names
    (``@org/pkg`` → ``org-pkg``).
    """
    pkg_safe = _TAG_SAFE_RE.sub("-", package).strip("-")
    ver_safe = _TAG_SAFE_RE.sub("-", version).strip("-")
    return f"deltapov-sandbox:{pkg_safe}-{ver_safe}"


def _image_exists(tag: str) -> bool:
    """Return True if a local image with ``tag`` is present."""
    res = subprocess.run(
        ["docker", "images", "-q", tag],
        capture_output=True, text=True,
    )
    return bool(res.stdout.strip())


def build_sandbox_image(
    package: str,
    version: str,
    dockerfile: Optional[Path] = None,
    force: bool = False,
) -> str:
    """Build (or reuse) a per-package sandbox image.

    - ``dockerfile`` defaults to ``deltapov/Dockerfile.sandbox`` resolved
      relative to this file's package layout.
    - ``force=True`` rebuilds even when the tag already exists locally.
    - Returns the image tag; raises ``SandboxBuildError`` on failure.
    """
    if dockerfile is None:
        dockerfile = Path(__file__).resolve().parents[2] / "Dockerfile.sandbox"

    tag = sandbox_image_tag(package, version)

    if not force and _image_exists(tag):
        log.info("[sandbox] reuse %s", tag)
        return tag

    if not Path(dockerfile).exists():
        raise SandboxBuildError(
            f"dockerfile not found: {dockerfile} — pass an explicit path"
        )

    log.info("[sandbox] building %s from %s", tag, dockerfile)
    cmd = [
        "docker", "build",
        "--build-arg", f"PACKAGE={package}",
        "--build-arg", f"VERSION={version}",
        "-t", tag,
        "-f", str(dockerfile),
        str(Path(dockerfile).parent),  # build context = directory of the Dockerfile
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise SandboxBuildError(
            f"docker build failed (exit={res.returncode}): "
            f"{(res.stderr or res.stdout).strip()[:600]}"
        )
    return tag


__all__ = ["build_sandbox_image", "sandbox_image_tag", "SandboxBuildError"]
