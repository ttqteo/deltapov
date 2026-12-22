"""Generate the DTE signature table from ACTUAL tool outputs (not hand-typed).

Motivation
----------
``the 30-case pilot results notes`` carried a hand-authored "Π"
column that said ``Π≠∅`` for command-injection rows. The actual DTE outputs say
``pi_count == 0`` for every case (guard-style patches add a predicate along an
unchanged data-flow path; ``Π = Path_vuln \\ Path_patch`` set-subtraction can
only see a *deleted* flow, so it stays ∅). This script regenerates the signature
columns directly from the cached DTE JSON so the table is tool-derived and
reproducible — re-run it and you get byte-identical output.

It joins, per package:
  - Σ/Π/Δ + ¬San==Δ check + guard-delta type  ← from results/corpus/disp_*/*_dte.json
  - s3: verdict of the first batch, where every case went to Z3+LLM ← history.jsonl  batch_label == batch-012
  - s4: verdict(s) of the later runs by backend + a VARIANCE flag ← history.jsonl

The guard-delta classification rule is intentionally explicit (see GUARD rules
below) so it can be audited; it is computed from the actual Δ strings, not
assigned by hand.

Usage
-----
    python -m scripts.tables.build_dte_table            # print + write .md
    python -m scripts.tables.build_dte_table --no-write # print only
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
from collections import defaultdict
from pathlib import Path

from deltapov.dte.guard_idiom import is_security_guard as _shared_is_security_guard
from scripts._paths import rel
from scripts._paths import ROOT

# --- transparent guard-delta classification (audited on ACTUAL Δ lines) ---
# A "shape/key-guard" rejects/filters by property name (prototype-pollution
# fixes). A "value-guard" validates the value/path (command-injection,
# path-traversal fixes). These are the two regimes that motivate the dispatch.
KEY_GUARD = re.compile(
    r"__proto__|constructor|prototype|hasOwnProperty|key\s*===|===\s*['\"]__|\bkey\b.*==="
)
VALUE_GUARD = re.compile(
    r"isValid|test\(|\.match\(|typeof|RegExp|replace\(|escape|sanitiz|normalize|"
    r"resolve\(|startsWith|indexOf\(['\"]\.\.|\.\."
)


def classify_guard(delta_lines: list[str]) -> str:
    if not delta_lines:
        return "Δ=∅"
    blob = " ".join(delta_lines)
    k, v = bool(KEY_GUARD.search(blob)), bool(VALUE_GUARD.search(blob))
    if k and not v:
        return "shape/key-guard"
    if v and not k:
        return "value-guard"
    if k and v:
        return "mixed"
    return "other-guard"


# --- analysis-layer security-guard precision filter (does NOT touch the DTE) ---
# The DTE's _GUARD_RE over-captures generic control flow (if(err), throw err;,
# numeric compares, logging). We do NOT mutate it (shared by survey script;
# changing Δ ripples into function_hints + the LLM prompt — a regression the
# project already hit and reverted). Instead we filter HERE, transparently, to
# measure how much of Δ is real security signal. A line is kept iff it compares
# against a string literal, names a pollution token, calls a validation
# primitive, throws with a literal message, or references a path-traversal token.
# The patterns live in deltapov/dte/guard_idiom.py, which holds the JavaScript
# and Python idioms side by side. The study claims the extractor ports across
# ecosystems by changing only the guard idiom; sharing one predicate is what
# makes that claim checkable rather than a matter of comparing two files.
def is_security_guard(line: str) -> bool:
    """True iff the added line carries patch-differential security signal.

    Thin wrapper over ``guard_idiom.is_security_guard(line, idiom="js")``,
    kept under this name because the table scripts import it from here.
    """
    return _shared_is_security_guard(line, idiom="js")


def norm(p: str | None) -> str:
    return (p or "").lower().strip()


def load_dte_signatures(pilot_dir: Path) -> dict[str, dict]:
    """package -> signature dict, from the authoritative disp_* DTE outputs."""
    sigs: dict[str, dict] = {}
    for d in sorted(glob.glob(str(pilot_dir / "disp_*"))):
        cands = [f for f in glob.glob(os.path.join(d, "*_dte.json")) if "timing" not in f]
        for f in sorted(cands, reverse=True):
            j = json.load(open(f, encoding="utf-8"))
            sig = j.get("signature")
            if sig:
                sigs[norm(sig.get("package"))] = {
                    "cwe": j.get("cwe", sig.get("cwe")),
                    "package": sig.get("package"),
                    "sigma": len(sig.get("sigma", [])),
                    "pi": len(sig.get("pi", [])),
                    "delta": sig.get("delta", []),
                    "not_san_eq_delta": sig.get("not_san") == sig.get("delta"),
                    "src": os.path.relpath(f, pilot_dir),
                }
                break
    return sigs


def load_verdicts(pilot_dir: Path):
    recs = [
        json.loads(l)
        for l in open(pilot_dir / "history.jsonl", encoding="utf-8")
        if l.strip()
    ]
    s3 = {
        norm(r.get("package")): bool(r.get("success"))
        for r in recs
        if r.get("batch_label") == "batch-012"
    }
    s4 = defaultdict(list)
    for r in recs:
        bid = str(r.get("batch_id", ""))
        if bid.startswith("s4") or bid == "batch-018-dispatch" or bid in (
            "s4-pbt-pathtrav",
            "s4-pbt-protopoll",
        ):
            s4[norm(r.get("package"))].append(
                (r.get("backend") or "z3", bool(r.get("success")))
            )
    return s3, s4


def s4_summary(runs: list[tuple[str, bool]]) -> tuple[str, bool]:
    """Reduce the later (s4) runs to (backend, ok) and detect disagreement (variance)."""
    if not runs:
        return "—", False
    # prefer a confirming run; report its backend
    ok_runs = [b for (b, ok) in runs if ok]
    backend = ok_runs[0] if ok_runs else runs[0][0]
    ok = bool(ok_runs)
    return backend, ok


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pilot-dir", default=str(ROOT / "results" / "corpus"))
    ap.add_argument("--no-write", action="store_true")
    args = ap.parse_args()
    pilot_dir = Path(args.pilot_dir)

    sigs = load_dte_signatures(pilot_dir)
    s3, s4 = load_verdicts(pilot_dir)

    lines: list[str] = []
    lines.append("# DTE signature table — tool-derived (regenerate via `build_dte_table.py`)\n")
    lines.append(
        "> Generated from `results/corpus/disp_*/*_dte.json` (signature) + "
        "`history.jsonl` (verdicts). NOT hand-authored. Π/Δ/guard-type are the "
        "actual DTE output.\n"
    )
    lines.append(
        "| CWE | package | Σ | Π | Δraw | Δsec | ¬San≡Δ | guard-delta type | s3 | s4 | confound | pbt-gain |"
    )
    lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|")

    pi_zero = pi_pos = nsd_all = 0
    gt_count: dict[str, int] = defaultdict(int)
    confound_pkgs: list[str] = []
    pbtgain_pkgs: list[str] = []
    noise_only_pkgs: list[str] = []  # Δraw>0 but no security guard survives
    for pk in sorted(sigs):
        s = sigs[pk]
        clean = [ln for ln in s["delta"] if is_security_guard(ln)]
        if s["delta"] and not clean:
            noise_only_pkgs.append(s["package"])
        gt = classify_guard(clean)
        gt_count[gt] += 1
        if s["pi"] == 0:
            pi_zero += 1
        else:
            pi_pos += 1
        if s["not_san_eq_delta"]:
            nsd_all += 1
        s3v = s3.get(pk)  # batch-012 == single-backend Z3+LLM
        runs = s4.get(pk, [])
        b4, ok4 = s4_summary(runs)
        # Same-backend disagreement = LLM variance. s3 IS a z3+llm run, so pool
        # its outcome with every s4 z3 run; if those outcomes are not unanimous,
        # the same backend gave different verdicts across runs.
        z3_outcomes = {ok for (b, ok) in runs if b == "z3"}
        if s3v is not None:
            z3_outcomes.add(s3v)
        confound = len(z3_outcomes) > 1
        # Cross-backend gain = z3/LLM did not solve it but PBT did (method win,
        # NOT variance). Legitimate complementarity, must not be miscounted.
        pbt_gain = (not s3v) and any(b == "pbt" and ok for (b, ok) in runs)
        if confound:
            confound_pkgs.append(s["package"])
        if pbt_gain:
            pbtgain_pkgs.append(s["package"])
        lines.append(
            f"| {s['cwe']} | {s['package']} | {s['sigma']} | "
            f"{'∅' if s['pi']==0 else s['pi']} | {len(s['delta'])} | {len(clean)} | "
            f"{'✓' if s['not_san_eq_delta'] else '✗'} | {gt} | "
            f"{'✅' if s3v else ('❌' if s3v is not None else '—')} | "
            f"{b4}:{'✅' if ok4 else '❌'} | {'⚠ confound' if confound else ''} | "
            f"{'★ pbt' if pbt_gain else ''} |"
        )

    n = len(sigs)
    lines.append("\n## Tally (tool-derived)\n")
    lines.append(f"- cases: **{n}**")
    lines.append(f"- `pi_count == 0`: **{pi_zero}/{n}**  ·  `pi_count > 0`: **{pi_pos}/{n}**")
    lines.append(f"- `¬San ≡ Δ` (byte-identical): **{nsd_all}/{n}**  → signature collapses to ⟨Σ, Δ⟩")
    lines.append("- guard-delta type (rule on **security-filtered** Δsec):")
    for k, v in sorted(gt_count.items(), key=lambda x: -x[1]):
        lines.append(f"    - {v:>2}  {k}")
    lines.append(
        f"- **noise-only Δ** (Δraw>0 but no security guard survives the filter — "
        f"DTE over-capture): **{len(noise_only_pkgs)}** — "
        f"{', '.join(noise_only_pkgs) or 'none'}"
    )
    lines.append(
        f"- **same-backend confound** (z3+LLM gave different verdicts across runs — "
        f"C1 evidence): **{len(confound_pkgs)}** — {', '.join(confound_pkgs) or 'none'}"
    )
    lines.append(
        f"- **cross-backend pbt-gain** (z3+LLM failed, PBT solved — method "
        f"complementarity, NOT variance): **{len(pbtgain_pkgs)}** — "
        f"{', '.join(pbtgain_pkgs) or 'none'}"
    )

    out = "\n".join(lines) + "\n"
    print(out)
    if not args.no_write:
        dest = pilot_dir / "dte_signature_table.md"
        dest.write_text(out, encoding="utf-8")
        print(f"[written] {rel(dest)}")


if __name__ == "__main__":
    main()