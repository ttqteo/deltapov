"""Rebuild-fidelity check for the held-out sandbox images lost
to an image cleanup on 2026-11-19.

Rebuilding is NOT bit-identical: Dockerfile.sandbox pins the target package with
``npm install --save-exact`` and fast-check to a fixed version, but the transitive
dependency tree and the ``node:18-alpine`` base re-resolve at build time. So before any
mass rebuild we must show the rebuild reproduces the FROZEN oracle verdict on the cases
whose frozen image still exists (ground truth).

Procedure per ground-truth case (seed 8821345, 90s timeout, authoritative oracle = L0):
  1. run L0 on the canonical tag while it is still the FROZEN image  -> frozen verdict
  2. build_sandbox_image(force=True): canonical tag becomes the REBUILT image
  3. run L0 on the canonical tag again                               -> rebuilt verdict
  4. compare (success, reason_code). All match -> rebuild is faithful to this corpus.

A ``-frozenbak`` backup tag of each ground-truth image must exist before running this, so
a divergent rebuild can be rolled back (``docker tag <tag>-frozenbak <tag>``).

Run from the repository root:  python -m scripts.extra_runs_nov.rebuild_fidelity
Exit 0 = all faithful; exit 1 = at least one mismatch (do NOT mass-rebuild).
"""
from __future__ import annotations

import shutil
from pathlib import Path

from scripts import ablation as A
from scripts.run_batch_dispatch import CONFIG
from scripts.config.eval_config import A1_BOUNDARY, EVAL_CONFIG
from deltapov.validator.sandbox_image import build_sandbox_image

SCRATCH = Path("results/extra_runs_nov/_fidelity")
_SANDBOX_DF = Path("Dockerfile.sandbox")
_CTX = Path("results/extra_runs_nov/_buildctx")   # minimal build context


def _minimal_dockerfile() -> Path:
    """Dockerfile.sandbox has no COPY/ADD, so the image is independent of the build
    context. Build from a context holding only the Dockerfile, so that no build tars the
    whole repository. The
    resulting image is byte-for-byte what the default-context build would produce."""
    _CTX.mkdir(parents=True, exist_ok=True)
    dst = _CTX / "Dockerfile.sandbox"
    if not dst.exists():
        shutil.copyfile(_SANDBOX_DF, dst)
    return dst


def rebuild(package: str, version: str) -> str:
    """Force-rebuild the canonical deltapov-sandbox image from Dockerfile.sandbox
    (minimal context). Returns the image tag."""
    return build_sandbox_image(package, version, dockerfile=_minimal_dockerfile(),
                               force=True)

# The 3 held-out cases whose FROZEN image survived the prune (ground truth).
GROUND_TRUTH = [
    ("CVE-2018-16487", "a1_boundary"),   # lodash 4.17.9
    ("CVE-2019-10792", "a1_boundary"),   # bodymen 1.0.0
    ("CVE-2020-28495", "a1_boundary"),   # total.js 3.4.6
]


def _cfg_map(setname: str) -> dict:
    m = dict(CONFIG)
    if setname == "a1_boundary":
        m.update(A1_BOUNDARY)
    elif setname == "eval":
        m.update(EVAL_CONFIG)
    return m


def run_l0(cve: str, setname: str, label: str) -> dict:
    """Run the deterministic L0 oracle on one case against the current canonical
    image tag. Returns the per-case row (success + reason)."""
    A.ABL = SCRATCH / label
    A.ABL.mkdir(parents=True, exist_ok=True)
    cfg = _cfg_map(setname)[cve]
    return A.run_case(cve, cfg, "L0", 1, None)


def check_one(cve: str, setname: str) -> dict:
    cfg = _cfg_map(setname)[cve]
    pkg, ver = cfg["pkg"], cfg["ver"]
    frozen = run_l0(cve, setname, "frozen")
    tag = rebuild(pkg, ver)                             # canonical tag -> rebuilt
    rebuilt = run_l0(cve, setname, "rebuilt")
    match = (bool(frozen.get("success")) == bool(rebuilt.get("success"))
             and str(frozen.get("reason")) == str(rebuilt.get("reason")))
    return {"cve": cve, "pkg": pkg, "ver": ver, "tag": tag, "match": match,
            "frozen": {"success": frozen.get("success"), "reason": frozen.get("reason")},
            "rebuilt": {"success": rebuilt.get("success"), "reason": rebuilt.get("reason")}}


def main() -> int:
    rows = []
    for cve, setname in GROUND_TRUTH:
        print(f"[fidelity] {cve} ({setname}) ...", flush=True)
        r = check_one(cve, setname)
        rows.append(r)
        print(f"  frozen  = {r['frozen']}")
        print(f"  rebuilt = {r['rebuilt']}")
        print(f"  MATCH   = {r['match']}")
    import json
    SCRATCH.mkdir(parents=True, exist_ok=True)
    (SCRATCH / "fidelity.json").write_text(json.dumps(rows, indent=2, default=str),
                                           encoding="utf-8")
    ok = all(r["match"] for r in rows)
    print(f"\n[fidelity] {sum(r['match'] for r in rows)}/{len(rows)} match -> "
          f"{'FAITHFUL (proceed)' if ok else 'MISMATCH (STOP, do not mass-rebuild)'}")
    print(f"[written] {SCRATCH/'fidelity.json'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
