#!/usr/bin/env python3
"""Regenerate SHA256SUMS over every tracked file.

    python -m scripts.gen_checksums

Writes forward-slash paths and LF line endings in the format `sha256sum -c` expects,
so the manifest verifies on Linux and macOS as well as on Windows:

    sha256sum -c SHA256SUMS

Files are taken from `git ls-files`, so anything gitignored (virtualenvs, caches,
regenerated reports) is excluded by construction and the manifest cannot drift from
what the repository actually ships.
"""
from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path

from scripts._paths import ROOT, rel
OUT = ROOT / "SHA256SUMS"
CHUNK = 1 << 20


def tracked_files() -> list[str]:
    """Every file git tracks, as repo-relative forward-slash paths."""
    res = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-z"],
        capture_output=True, check=True,
    )
    names = [n for n in res.stdout.decode("utf-8").split("\0") if n]
    # SHA256SUMS itself is regenerated here, so it can never checksum itself.
    return sorted(n for n in names if n != "SHA256SUMS")


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def main() -> int:
    lines, missing = [], []
    for name in tracked_files():
        p = ROOT / name
        if not p.is_file():
            missing.append(name)
            continue
        lines.append(f"{digest(p)}  {name}")

    # Explicit LF: writing this file with CRLF would break `sha256sum -c` on POSIX.
    with OUT.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")

    print(f"[written] {rel(OUT)} -- {len(lines)} files")
    if missing:
        print(f"[warn] {len(missing)} tracked path(s) not present on disk:", file=sys.stderr)
        for name in missing[:10]:
            print(f"    {name}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
