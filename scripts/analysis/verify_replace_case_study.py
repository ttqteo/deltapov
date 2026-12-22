#!/usr/bin/env python3
"""Standalone case study: Z3 SAT (incomplete patch) vs UNSAT (complete patch).

This is a SEPARATE research artifact, fully decoupled from the PoV-synthesis
pipeline. It answers an *orthogonal* question — "does any payload bypass the
patch's replace-sanitizer?" — WITHOUT touching synthesis. (The pipeline's job
is to generate a PoV for the *vulnerable* version, where the sanitizer is
absent; the patch-completeness question modelled here must never suppress that.)

No Docker / Joern / pipeline strategy needed — only z3. Reads the real
patch.diff of each CVE, extracts the ``replace``-based sanitizer itself, and
solves an inline SMT encoding.

  Run 1  CVE-2017-16029 (real, single-pass replace)  -> SAT, payload "...."
  Run 2  CVE-2018-3733  (real, while-loop replace)   -> UNSAT (patch-complete)
  Run 3  CVE-2018-3733  WEAKENED (while removed)      -> SAT, payload "...."

Contribution: Z3 distinguishes a *complete* loop sanitizer (UNSAT) from an
*incomplete* single-pass one (SAT) — a signal no provenance-only baseline
(FINE/PoCGen) produces.

Bounded-unrolling: z3's string theory cannot decide the unbounded ``while``
fixpoint (returns ``unknown``), so the loop is unrolled k = L // 2 times under
``len(path) <= L`` — empirically the minimal depth that yields UNSAT. The bound
L is a soundness scope: UNSAT certifies "no traversal payload of length <= L
survives the loop".

Usage:  python -m scripts.analysis.verify_replace_case_study
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import z3

from scripts._paths import ROOT
_DATASET = ROOT / "dataset" / "npm"

_REPLACE_CALL_RE = re.compile(r"\.replace\s*\(")
_LOOP_RE = re.compile(r"\b(while|for)\s*\(")

# Bounded-unroll parameters (see module docstring). L is the soundness scope.
_L = 12
_K = _L // 2


def _added_lines(cve_id: str) -> list[str]:
    """Return added (`+`) lines of a CVE's patch.diff, markers stripped."""
    diff = (_DATASET / cve_id / "patch.diff").read_text(encoding="utf-8")
    out = []
    for ln in diff.splitlines():
        if ln.startswith("+") and not ln.startswith("+++"):
            out.append(ln[1:].strip())
    return out


def _find_replace_sanitizer(lines: list[str]) -> dict | None:
    """Find a ``.replace(...)`` line that strips a traversal segment (``..``).

    Returns ``{"needle": "..", "looped": bool}`` or None. ``looped`` is True
    when the line carries a ``while``/``for`` wrapper (fixpoint loop) vs a
    single-pass replace.
    """
    for line in lines:
        if not _REPLACE_CALL_RE.search(line):
            continue
        if ".." not in line.replace("\\", ""):
            continue
        return {"needle": "..", "looped": bool(_LOOP_RE.search(line))}
    return None


def _build_smt(guard: dict) -> str:
    """Inline SMT-LIB2: trigger over the post-sanitizer value `clean`."""
    n = guard["needle"]
    lines = ["(declare-const path String)"]
    if not guard["looped"]:
        lines.append("(declare-const clean String)")
        lines.append(f'(assert (= clean (str.replace path "{n}" "")))')
    else:
        lines.append(f"(assert (<= (str.len path) {_L}))")
        prev = "path"
        for i in range(_K):
            cur = f"_t{i}"
            lines.append(f"(declare-const {cur} String)")
            lines.append(f'(assert (= {cur} (str.replace {prev} "{n}" "")))')
            prev = cur
        lines.append("(declare-const clean String)")
        lines.append(f"(assert (= clean {prev}))")
    lines.append(f'(assert (str.contains clean "{n}"))')
    lines.append("(check-sat)")
    return "\n".join(lines)


def _solve(guard: dict):
    s = z3.Solver()
    s.set("timeout", 15000)
    s.add(z3.parse_smt2_string(_build_smt(guard)))
    status = s.check()
    payload = ""
    if status == z3.sat:
        m = s.model()
        for d in m.decls():
            if d.name() == "path":
                payload = str(m[d]).strip('"')
    return str(status), payload


def main() -> int:
    g16029 = _find_replace_sanitizer(_added_lines("CVE-2017-16029"))
    g3733 = _find_replace_sanitizer(_added_lines("CVE-2018-3733"))
    g3733_weak = dict(g3733 or {}, looped=False)  # ablation: drop the while

    runs = [
        ("Run 1  CVE-2017-16029 real (single-pass)", "sat", g16029),
        ("Run 2  CVE-2018-3733  real (while-loop)  ", "unsat", g3733),
        ("Run 3  CVE-2018-3733  weakened (no while)", "sat", g3733_weak),
    ]

    print(f"{'case':42s} {'expect':6s} {'z3':8s} {'payload':10s} ok")
    print("-" * 80)
    all_ok = True
    for label, expect, guard in runs:
        if guard is None:
            print(f"{label:42s} {expect:6s} {'NO-GUARD':8s} {'':10s} FAIL")
            all_ok = False
            continue
        status, payload = _solve(guard)
        ok = status == expect
        all_ok &= ok
        print(f"{label:42s} {expect:6s} {status:8s} {payload!r:10s} {'PASS' if ok else 'FAIL'}")

    print("-" * 80)
    print("Run 2 vs Run 3: identical package; the `while` wrapper alone flips UNSAT<->SAT")
    print("=> Z3 yields a patch-completeness signal a solver-less baseline cannot.")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
