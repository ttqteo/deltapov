"""Re-measure Pi for an explicit list of ids.

Reuses run_case() from rerun_pi_pilot so the logic is identical; only the id list
differs (the pilot rerun covers 30 ids; the command-injection cases scp/libnmap are
outside that set but have _src materialised). Run in Docker exactly like
rerun_pi_pilot:

    docker run --rm -e PYTHONPATH=/work -v "$PWD":/work \
        deltapov:dev \
        python -B scripts/analysis/rerun_pi_subset.py CVE-2019-10776 CVE-2018-16461
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from deltapov.dte.joern_wrapper import JoernCLI
from scripts.analysis.rerun_pi_pilot import run_case, ROOT
from scripts._paths import rel

OUT = ROOT / "pi_rerun_subset_c1.json"


def main():
    ids = sys.argv[1:]
    if not ids:
        print("usage: rerun_pi_subset.py <id> [<id> ...]")
        sys.exit(2)
    joern = JoernCLI()
    print(f"joern available: {joern.is_available()}")
    print(f"subset ids: {ids}")
    print("=" * 100)
    rows = []
    for cid in ids:
        r = run_case(cid, joern)
        rows.append(r)
        if "err" in r:
            print(f"{cid:24} ERR {r['err']}", flush=True)
        else:
            note = "Π=∅" if not r["pi"] else "Π≠∅"
            print(f"{cid:24} cwe={r['cwe']} Σ(src)={r['sigma']} Π={r['pi']} "
                  f"Δ={r['delta']} reason={r['reason']} {note}", flush=True)
    OUT.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    print(f"\nwrote {rel(OUT)}")


if __name__ == "__main__":
    main()
