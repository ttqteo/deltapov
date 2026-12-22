"""Rebuild the sandbox images lost to an image cleanup on 2026-11-19, after
the fidelity check (scripts/extra_runs_nov/rebuild_fidelity.py) has shown rebuilds reproduce the frozen
oracle verdict on the 3 surviving ground-truth images.

Rebuilds:
  - the held-out (A1_BOUNDARY) images that are currently absent (needed for both the
    held-out runs of both call repairs), and
  - pathval (CVE-2020-7751), the one census case that is a dot-path default-break (the
    correction bites there, so it must run for real, not be carried).

It does NOT rebuild:
  - the 10 pilot images: all non-dot-path, so L_cs_rule_keep == L0 there by behaviour
    (proven, carried from the recorded run, disclosed in the report);
  - the other 2 missing census images (lodash CVE-2018-3721 merge, patchmerge
    CVE-2021-25916 merge): also non-dot-path, carried from the recorded L0 verdict.

Each build uses the minimal-context builder from rebuild_fidelity (identical image,
Dockerfile.sandbox has no COPY). Run from the repository root AFTER fidelity passes:
    python -m scripts.extra_runs_nov.rebuild_heldout
"""
from __future__ import annotations

import json
from pathlib import Path

from scripts.config.eval_config import A1_BOUNDARY, EVAL_CONFIG
from scripts.extra_runs_nov.rebuild_fidelity import rebuild, SCRATCH
from deltapov.validator.sandbox_image import (
    sandbox_image_tag, _image_exists, SandboxBuildError)

# census dot-path default-break whose image was also pruned (correction bites here).
PATHVAL = ("CVE-2020-7751", EVAL_CONFIG["CVE-2020-7751"])


def _missing(cfg_map: dict) -> list[tuple[str, dict]]:
    return [(cve, c) for cve, c in cfg_map.items()
            if not _image_exists(sandbox_image_tag(c["pkg"], c["ver"]))]


def main() -> int:
    targets = _missing(A1_BOUNDARY) + [PATHVAL]
    print(f"[rebuild] {len(targets)} images to rebuild "
          f"({len(targets) - 1} held-out + pathval)")
    rows = []
    for cve, c in targets:
        pkg, ver = c["pkg"], c["ver"]
        try:
            tag = rebuild(pkg, ver)
            ok = _image_exists(tag)
            print(f"  [ok]   {cve:24} {tag}")
            rows.append({"cve": cve, "pkg": pkg, "ver": ver, "tag": tag, "built": ok})
        except SandboxBuildError as e:  # record the build failure, continue, report at end
            print(f"  [FAIL] {cve:24} {pkg}@{ver}: {str(e)[:160]}")
            rows.append({"cve": cve, "pkg": pkg, "ver": ver, "built": False,
                         "error": str(e)[:300]})
    SCRATCH.mkdir(parents=True, exist_ok=True)
    (SCRATCH / "rebuilt_images.json").write_text(
        json.dumps(rows, indent=2, default=str), encoding="utf-8")
    built = sum(1 for r in rows if r.get("built"))
    print(f"\n[rebuild] {built}/{len(rows)} built")
    print(f"[written] {SCRATCH/'rebuilt_images.json'}")
    return 0 if built == len(rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
