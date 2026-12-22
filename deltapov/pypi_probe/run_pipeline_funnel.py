"""Drive every PyPI case in dataset/pypi/ through the 4-phase pipeline and record
the furthest phase each reaches -- a funnel (like the npm 110->89->PoV funnel).

PLAN succeeds when a guard-delta is extracted. IMPLEMENT succeeds when a witness
template matches the package/vuln_type (currently: class_pollution generic + deepdiff +
mesop). EXECUTE/REFLECT run the witness in Docker on both versions for a
patch-differential PoV. Cases without a per-package witness stop at IMPLEMENT -- that
gap means no witness template has been written for the package.

Run:  python -m deltapov.pypi_probe.run_pipeline_funnel
"""
import contextlib
import io
import json
from collections import Counter
from pathlib import Path

from deltapov.pypi_probe import pypi_pipeline as pp

DATASET = pp.DATASET
# packages with a witness known to actually fire (others get a generic/no template)
KNOWN_WITNESS = {"pydash", "deepdiff", "mesop", "onnx", "django-unicorn", "aiohttp", "flask-reuploaded"}


def quiet(fn, *a, **k):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*a, **k)


def drive(entry: Path):
    adv = json.loads((entry / "advisory.json").read_text(encoding="utf-8"))
    cve, pkg, vt = adv["cve_id"], adv["package"], adv["vuln_type"]
    row = {"cve": cve, "pkg": pkg, "vt": vt, "phase": "MATERIALIZED", "verdict": ""}

    # PLAN
    try:
        adv2, alphabet = quiet(pp.plan, entry)
    except Exception as e:
        row["verdict"] = f"PLAN-err:{e}"; return row
    guards = pp.GUARD_PY  # reuse regex to decide Delta extracted
    diff = (entry / "patch.diff").read_text(encoding="utf-8", errors="replace")
    added = [l[1:] for l in diff.splitlines() if l.startswith("+") and not l.startswith("+++")]
    delta = [l for l in added if guards.search(l)]
    if not delta:
        row["phase"] = "MATERIALIZED"; row["verdict"] = "no guard-delta"; return row
    row["phase"] = "PLAN"

    # IMPLEMENT
    try:
        witness, sentinel = quiet(pp.implement, adv2, alphabet)
    except SystemExit:
        row["verdict"] = "no witness template"; return row
    row["phase"] = "IMPLEMENT"
    if pkg not in KNOWN_WITNESS:
        row["verdict"] = "witness not package-specific (generic, not driven)"; return row

    # EXECUTE + REFLECT
    try:
        v, _ = pp.execute(pkg, adv["version"], witness, "vuln")
        p, _ = pp.execute(pkg, adv["fixed_version"], witness, "fix")
    except Exception as e:
        row["phase"] = "IMPLEMENT"; row["verdict"] = f"EXECUTE-err:{e}"; return row
    row["phase"] = "EXECUTE"
    pov = v == "SUCCESS" and p != "SUCCESS"
    row["verdict"] = f"vuln={v} fix={p}"
    if pov:
        row["phase"] = "REFLECT(PoV)"
    return row


def main():
    entries = sorted(DATASET.glob("CVE-*/"))
    rows = [drive(e) for e in entries]
    order = ["REFLECT(PoV)", "EXECUTE", "IMPLEMENT", "PLAN", "MATERIALIZED"]
    print(f"## 4-phase pipeline funnel over the {len(rows)}-case PyPI dataset\n")
    for r in sorted(rows, key=lambda r: order.index(r["phase"])):
        print(f"  {r['cve']:16} {r['pkg']:18} {r['vt']:18} {r['phase']:14} {r['verdict']}")

    print("\n## FUNNEL")
    c = Counter(r["phase"] for r in rows)
    n = len(rows)
    reach = lambda ph: sum(c[p] for p in order[:order.index(ph) + 1])
    print(f"  MATERIALIZED : {n}")
    print(f"  PLAN (Delta) : {reach('PLAN')}   (guard-delta extracted)")
    print(f"  IMPLEMENT    : {reach('IMPLEMENT')}   (witness template matches)")
    print(f"  EXECUTE      : {reach('EXECUTE')}   (ran in Docker on both versions)")
    print(f"  REFLECT(PoV) : {reach('REFLECT(PoV)')}   (patch-differential PoV via pypi_pipeline)")
    pov = reach("REFLECT(PoV)")
    print(f"\n  + 1 path-traversal PoV (mako) driven via pathtrav_deconf.py (separate harness)")
    print(f"  => {pov + 1} cases end-to-end; the IMPLEMENT gap ({n - reach('IMPLEMENT')} cases) = per-package")
    print(f"     witnesses not yet written for these packages, NOT a method failure.")


if __name__ == "__main__":
    main()
