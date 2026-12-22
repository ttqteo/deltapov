"""Re-measure Pi over the pilot set with the corrected flow parser.

The signatures recorded for the pilot have an empty Pi on 28/28 cases because of a
bug: path_diff rendered flows as a table that the parser dropped. This re-runs DTE
with the corrected parser to get the real Pi distribution (DELETION -> Pi!=empty expected; GUARD -> may stay
empty for the legitimate reason that the guard does not remove the path).

Self-contained: uses the already-materialised _src/{pre,post} trees under
results/corpus/<id>/, regenerates the unified diff from pre vs post (no dataset
patch.diff needed), copies into a tempdir so results/corpus is never mutated, and
calls extract_signature with the fixed code. Run inside deltapov:dev WITH
PYTHONPATH so the mounted (fixed) source is used, not the baked-in old package:

    docker run --rm -e PYTHONPATH=/work \
        -v "$PWD":/work deltapov:dev \
        python -B scripts/analysis/rerun_pi_pilot.py
"""
from __future__ import annotations

import difflib
import json
import shutil
import tempfile
from pathlib import Path

from deltapov.dte.taint_signature import extract_signature
from deltapov.dte.joern_wrapper import JoernCLI

from scripts._paths import ROOT as _REPO, rel

ROOT = _REPO / "results" / "corpus"
DATASET = _REPO / "dataset" / "npm"
PILOT_SET = _REPO / "scripts" / "config" / "pilot_set.txt"
OUT = ROOT / "pi_rerun_fixed.json"


def pilot_ids() -> list[str]:
    ids = []
    for ln in PILOT_SET.read_text(encoding="utf-8").splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        ids.append(ln.split()[0])
    return ids


def gen_diff(pre: Path, post: Path) -> str:
    """Unified diff of corresponding files in pre vs post (git-ish a/ b/ paths)."""
    chunks: list[str] = []
    names = sorted({p.name for p in pre.rglob("*.js")} | {p.name for p in post.rglob("*.js")})
    for name in names:
        pf = next(iter(pre.rglob(name)), None)
        qf = next(iter(post.rglob(name)), None)
        a = pf.read_text(encoding="utf-8").splitlines(keepends=True) if pf else []
        b = qf.read_text(encoding="utf-8").splitlines(keepends=True) if qf else []
        chunks.extend(difflib.unified_diff(a, b, fromfile=f"a/{name}", tofile=f"b/{name}"))
    return "".join(chunks)


def run_case(cid: str, joern: JoernCLI) -> dict:
    case = ROOT / cid
    src_pre, src_post = case / "_src" / "pre", case / "_src" / "post"
    if not src_pre.is_dir() or not src_post.is_dir():
        return {"id": cid, "err": "no _src/pre or _src/post"}

    # Advisory + diff: prefer the canonical dataset entry, fall back to the
    # pilot run's copy / a regenerated diff so a missing dataset file degrades
    # gracefully rather than skipping the case.
    ds = DATASET / cid
    adv_path = ds / "advisory.json"
    if not adv_path.exists():
        adv_path = case / "03_advisory.json"
    advisory = json.loads(adv_path.read_text(encoding="utf-8")) if adv_path.exists() else {}

    work = Path(tempfile.mkdtemp(prefix=f"pi_{cid.replace('/', '_')}_"))
    pre, post = work / "pre", work / "post"
    shutil.copytree(src_pre, pre)
    shutil.copytree(src_post, post)

    diff_path = ds / "patch.diff"
    diff = diff_path.read_text(encoding="utf-8") if diff_path.exists() else gen_diff(pre, post)

    try:
        sig = extract_signature(pre, post, advisory, joern, diff_text=(diff or None))
    except Exception as exc:  # noqa: BLE001 — one bad case must not kill the batch
        return {"id": cid, "err": type(exc).__name__ + ": " + str(exc)[:90]}
    finally:
        shutil.rmtree(work, ignore_errors=True)

    diag = sig.diagnostics or {}
    # Classify WHY Pi is empty (only meaningful when pi==0):
    #   skipped  -> Sigma=0 or no sinks (uninformative)
    #   pre      -> paths_vuln empty: vuln-side extraction miss (Joern blind / no flow)
    #   post     -> paths_patch empty (but not pre): patch removed the path
    #   clean    -> both sides non-empty and EQUAL: guard added, path not removed (legit)
    if "skipped" in diag:
        reason = "skipped(" + diag["skipped"].get("reason", "?") + ")"
    elif "pre" in diag:
        reason = "vuln_extract_miss"
    elif "post" in diag:
        reason = "patch_removed_path"
    else:
        reason = "legit_guard" if not sig.pi else "has_pi"
    return {
        "id": cid,
        "pkg": advisory.get("package"),
        "cwe": sig.cwe,
        "sigma": len(sig.sigma),
        "pi": len(sig.pi),
        "delta": len(sig.delta),
        "diag": ",".join(diag.keys()) or "clean",
        "reason": reason,
        "pi_sample": str(sig.pi[0])[:60] if sig.pi else None,
    }


def main():
    joern = JoernCLI()
    print(f"joern available: {joern.is_available()}")
    ids = pilot_ids()
    print(f"pilot cases: {len(ids)}")
    hdr = f"{'id':24} {'cwe':9} {'Σ':>4} {'Π':>4} {'Δ':>4}  {'reason':18} note"
    print("=" * 104); print(hdr); print("-" * 104)
    rows = []
    for cid in ids:
        r = run_case(cid, joern)
        rows.append(r)
        if "err" in r:
            print(f"{cid:24} {'-':9} {'-':>4} {'-':>4} {'-':>4}  {'ERR':18} {r['err']}", flush=True)
        else:
            note = f"Π={'≠∅' if r['pi'] else '∅'}"
            if r["pi_sample"]:
                note += f"  e.g. {r['pi_sample']}"
            print(f"{r['id']:24} {str(r['cwe']):9} {r['sigma']:>4} {r['pi']:>4} {r['delta']:>4}  {r['reason']:18} {note}", flush=True)

    OUT.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    ok = [r for r in rows if "err" not in r]
    nonempty = [r for r in ok if r["pi"]]
    print("\n" + "=" * 104)
    print(f"cases run: {len(rows)}  ok: {len(ok)}  errors: {len(rows) - len(ok)}")
    print(f"Π≠∅: {len(nonempty)}/{len(ok)}   Π=∅: {len(ok) - len(nonempty)}/{len(ok)}")
    by_cwe: dict = {}
    for r in ok:
        d = by_cwe.setdefault(r["cwe"], [0, 0])
        d[0] += 1
        d[1] += 1 if r["pi"] else 0
    for cwe, (tot, ne) in sorted(by_cwe.items()):
        print(f"  {cwe}: Π≠∅ {ne}/{tot}")
    print("\nWhy Π=∅ (reason breakdown):")
    by_reason: dict = {}
    for r in ok:
        if not r["pi"]:
            by_reason[r["reason"]] = by_reason.get(r["reason"], 0) + 1
    for reason, n in sorted(by_reason.items(), key=lambda x: -x[1]):
        print(f"  {reason}: {n}")
    print(f"\nwrote {rel(OUT)}")


if __name__ == "__main__":
    main()
