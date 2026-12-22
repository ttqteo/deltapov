"""Cheap package introspection — read metadata + README excerpt from an
already-built per-package sandbox image.

The LLM concretizer feeds these into the prompt so it picks the package's
ACTUAL API surface (constructor vs plain object vs HTTP server, etc.) rather
than guessing from a generic candidate-sinks list.

Strategy: spin a transient container that prints the relevant files, capture
stdout, parse. ~1-2 s per call; idempotent once the caller caches the result
per (package, version).
"""
from __future__ import annotations

import json
import logging
import re
import subprocess
from dataclasses import dataclass
from typing import Optional


log = logging.getLogger(__name__)


_README_HEAD_BYTES = 2000  # cap so the LLM prompt stays compact


@dataclass
class PackageIntrospection:
    package: str
    version: Optional[str] = None
    main: Optional[str] = None        # package.json "main" entry
    types: Optional[str] = None       # package.json "types" / "typings"
    description: Optional[str] = None
    keywords: Optional[list] = None
    exports: Optional[dict] = None    # package.json "exports"
    bin: Optional[object] = None      # package.json "bin" — str | dict | None
    readme_excerpt: Optional[str] = None  # first ~2 KB of README
    shape: Optional[str] = None       # derived: "cli" | "library" — see detect_shape()

    def to_dict(self) -> dict:
        return {
            "package": self.package,
            "version": self.version,
            "main": self.main,
            "types": self.types,
            "description": self.description,
            "keywords": self.keywords,
            "exports": self.exports,
            "bin": self.bin,
            "readme_excerpt": self.readme_excerpt,
            "shape": self.shape,
        }


_CLI_KEYWORDS = frozenset({
    "cli", "command-line", "commandline", "command", "binary", "executable",
    "webserver", "static-server", "http-server",
})


def detect_shape(pkg_json: dict) -> str:
    """Classify package surface from ``package.json`` metadata.

    Returns:
        - ``"cli"`` — standalone binary or auto-starting server. ``require()``
          either has no useful exports, or has a side-effect (binds a port,
          spawns a child, etc). PoV must shell out / HTTP in, NOT call
          a handler.
        - ``"library"`` — exports an API surface the PoV can call directly.
          Default when no CLI signal is present.

    Decision rule (priority order):
        1. ``main`` points into ``bin/`` → CLI (main IS the CLI script).
        2. No ``main`` AND ``bin`` set → CLI (no library surface published).
        3. ``main`` points outside ``bin/`` → **library, even when ``bin``
           is set** (dual-mode package — e.g. ``crud-file-server`` exports
           ``handleRequest`` *and* publishes a CLI). PoV should prefer the
           library surface because handler invocation is deterministic and
           avoids the spawn+HTTP race the CLI variant relies on.
        4. Otherwise: keyword-based fallback (``cli``, ``webserver``, ...).
        5. Default ``library``.

    Why prioritise library when ``main`` exists: a check on the pilot cases
    on CVE-2018-3733 (``crud-file-server``) showed that flagging dual-mode
    packages as CLI caused a passing library-template PoV to switch to a
    fragile spawn variant. Per-package rules are deliberately not added: the
    shape decision has to stay mechanical.

    Static-only: runtime detection would require executing the package —
    the very behaviour we are trying to classify. Static signals catch
    common cases (hostr, http-server, serve, live-server) without paying
    the executor cost.
    """
    main = (pkg_json.get("main") or "").lower()
    has_bin = bool(pkg_json.get("bin"))

    if "/bin/" in main or main.startswith("bin/"):
        return "cli"
    if has_bin and not main:
        return "cli"
    if main:
        # main outside bin/ → library surface published. Dual-mode packages
        # land here even when ``bin`` is set; PoV uses the library template.
        return "library"

    keywords = pkg_json.get("keywords") or []
    for kw in keywords:
        if isinstance(kw, str) and kw.lower() in _CLI_KEYWORDS:
            return "cli"
    return "library"


def inspect_package(image_tag: str, package: str) -> Optional[PackageIntrospection]:
    """Read package.json + README head from inside ``image_tag``.

    Runs a one-shot read-only container (network=none) that catenates the
    files. Returns ``None`` if the image cannot be probed (don't fail the
    pipeline — the LLM falls back to candidate_sinks-only context).
    """
    pkg_path = f"/app/node_modules/{package}"
    # Single shell that emits a JSON envelope so we can parse it back
    # robustly regardless of file content.
    cmd = (
        "set -e; "
        f"if [ -f {pkg_path}/package.json ]; then "
        f"  echo '__PKGJSON_START__'; cat {pkg_path}/package.json; echo '__PKGJSON_END__'; "
        "fi; "
        f"for r in {pkg_path}/README.md {pkg_path}/README.markdown {pkg_path}/readme.md {pkg_path}/README; do "
        "  if [ -f \"$r\" ]; then "
        f"   echo '__README_START__'; head -c {_README_HEAD_BYTES} \"$r\"; echo; echo '__README_END__'; "
        "    break; "
        "  fi; "
        "done"
    )
    try:
        res = subprocess.run(
            ["docker", "run", "--rm", "--network", "none",
             "--entrypoint", "sh", image_tag, "-c", cmd],
            capture_output=True, text=True, timeout=15,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
        log.warning("[inspect] docker probe failed for %s: %s", image_tag, exc)
        return None

    if res.returncode != 0:
        log.warning("[inspect] probe exited %s for %s: %s",
                    res.returncode, image_tag, res.stderr.strip()[:200])
        return None

    out = res.stdout

    pkg_json = _slice_between(out, "__PKGJSON_START__", "__PKGJSON_END__")
    readme = _slice_between(out, "__README_START__", "__README_END__")

    info = PackageIntrospection(package=package)
    if pkg_json:
        try:
            data = json.loads(pkg_json)
            info.version = data.get("version")
            info.main = data.get("main")
            info.types = data.get("types") or data.get("typings")
            info.description = data.get("description")
            info.keywords = data.get("keywords")
            info.exports = data.get("exports")
            info.bin = data.get("bin")
            info.shape = detect_shape(data)
        except json.JSONDecodeError as exc:
            log.warning("[inspect] package.json parse failed for %s: %s", package, exc)
    if readme:
        info.readme_excerpt = readme.strip()
    return info


def _slice_between(text: str, start: str, end: str) -> Optional[str]:
    m = re.search(re.escape(start) + r"\n?(.*?)\n?" + re.escape(end), text, re.DOTALL)
    return m.group(1) if m else None


__all__ = ["inspect_package", "PackageIntrospection", "detect_shape"]
