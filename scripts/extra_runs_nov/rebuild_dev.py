"""Rebuild the 12 development (pooled-61) sandbox images lost to the
image cleanup of 2026-11-19, so that L_cs_llm can run for real on all 61 dev cases instead of
49 + 12 behavioral carries.

The 12 are exactly the cases L_cs_rule_keep.json carried from L0 (``carried: true``):
  - 10 are in ablation.CONFIG (the pooled dev set), and
  - 2 are census-merge cases in EVAL_CONFIG/CENSUS_GAP (lodash 4.17.4 merge,
    patchmerge 1.0.0) that rebuild_heldout.py deliberately left for the carry.

Each build reuses the minimal-context builder from rebuild_fidelity (identical image,
Dockerfile.sandbox has no COPY). Run from the repository root AFTER fidelity passes:
    python -m scripts.extra_runs_nov.rebuild_dev
Rebuilding is NOT bit-identical (transitive deps + node:18-alpine re-resolve); the
fidelity gate (scripts/extra_runs_nov/rebuild_fidelity.py) must have shown faithful first, and the
rebuild is disclosed in the paper.
"""
from __future__ import annotations

import json
from pathlib import Path

from scripts import ablation as A
from scripts.config.eval_config import EVAL_CONFIG, CENSUS_GAP, A1_BOUNDARY
from scripts.extra_runs_nov.rebuild_fidelity import rebuild, SCRATCH
from deltapov.validator.sandbox_image import (
    sandbox_image_tag, _image_exists, SandboxBuildError)

DEV_SUMMARY = Path("results/extra_runs_nov/dev/L_cs_rule_keep.json")


def _cfg_all() -> dict:
    m = dict(A.CONFIG)
    for extra in (EVAL_CONFIG, CENSUS_GAP, A1_BOUNDARY):
        m.update(extra)
    return m


def _targets() -> list[tuple[str, dict]]:
    carried = [r for r in json.loads(DEV_SUMMARY.read_text(encoding="utf-8"))["rows"]
               if r.get("carried")]
    cfg = _cfg_all()
    out = []
    for r in carried:
        cve = r["cve"]
        c = cfg.get(cve)
        if c is None:
            raise SystemExit(f"[rebuild] {cve} not in any config map")
        if not _image_exists(sandbox_image_tag(c["pkg"], c["ver"])):
            out.append((cve, c))
    return out


def main() -> int:
    targets = _targets()
    print(f"[rebuild] {len(targets)} dev images to rebuild")
    rows = []
    for cve, c in targets:
        pkg, ver = c["pkg"], c["ver"]
        try:
            tag = rebuild(pkg, ver)
            ok = _image_exists(tag)
            print(f"  [ok]   {cve:24} {tag}")
            rows.append({"cve": cve, "pkg": pkg, "ver": ver, "tag": tag, "built": ok})
        except SandboxBuildError as e:
            print(f"  [FAIL] {cve:24} {pkg}@{ver}: {str(e)[:160]}")
            rows.append({"cve": cve, "pkg": pkg, "ver": ver, "built": False,
                         "error": str(e)[:300]})
    SCRATCH.mkdir(parents=True, exist_ok=True)
    (SCRATCH / "rebuilt_dev_images.json").write_text(
        json.dumps(rows, indent=2, default=str), encoding="utf-8")
    built = sum(1 for r in rows if r.get("built"))
    print(f"\n[rebuild] {built}/{len(rows)} built")
    print(f"[written] {SCRATCH/'rebuilt_dev_images.json'}")
    return 0 if built == len(rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
