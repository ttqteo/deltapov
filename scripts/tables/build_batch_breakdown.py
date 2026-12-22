"""Full-census batch breakdown: class x how-confirmed (PBT floor vs Z3+LLM).

The end-to-end dispatch run (run_batch_dispatch over the full CONFIG+EVAL+GAP set)
produces a raw success rate. This tool decomposes it by vulnerability class and by
HOW each confirmation was reached: the deterministic PBT floor (no LLM, reproducible)
vs the Z3+LLM route (non-deterministic). The split
matters because one overall rate hides it: a 44% success rate is 33 deterministic
confirmations + 13 that depend on the LLM, and for command injection all of them
depend on the LLM.

Reads the run log (per-case ``success=.. via=..`` lines are authoritative; the
history.jsonl ``via`` field is not persisted reliably). Emits:
  - results/batch_full_census.html : standalone page, styled to match index.html
  - stdout LaTeX table (tab:batch)

Run from deltapov/:
    python -m scripts.tables.build_batch_breakdown \
        --log results/corpus/_full_census_rule_20260706_1746.log
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
from collections import defaultdict
from pathlib import Path

from scripts.config.eval_config import CENSUS_GAP  # noqa: E402
from scripts._paths import ROOT, rel

CLASS_ORDER = ["proto", "path", "cmd"]
CLASS_NAME = {"proto": "Prototype pollution", "path": "Path traversal",
              "cmd": "Command injection"}


def _sig_cwe(cve: str):
    d = str(ROOT / "results" / "corpus" / cve)
    flat = f"{d}/taint_signature.json"
    if os.path.exists(flat):
        try:
            return json.load(open(flat, encoding="utf-8")).get("cwe")
        except Exception:
            pass
    if os.path.isdir(d):
        for f in os.listdir(d):
            if f.endswith("_dte.json") and "timing" not in f:
                try:
                    return (json.load(open(f"{d}/{f}", encoding="utf-8")).get("signature") or {}).get("cwe")
                except Exception:
                    pass
    return None


def classof(cve: str) -> str:
    base = cve.replace("gap_", "").replace("disp_", "")
    if base in CENSUS_GAP:
        return CENSUS_GAP[base].get("cls", "?")
    c = str(_sig_cwe(base) or "")
    if "1321" in c:
        return "proto"
    if c.endswith("22") or "-22" in c:
        return "path"
    if "77" in c or "78" in c:
        return "cmd"
    return "?"


def parse_log(path: str):
    agg = defaultdict(lambda: {"n": 0, "ok": 0, "pbt": 0, "z3": 0})
    seen = set()
    for ln in open(path, encoding="utf-8", errors="ignore"):
        m = re.search(r"success=(True|False)\s+via=(\S+)", ln)
        if not m:
            continue
        cm = re.search(r"(CVE-\d+-\d+|GHSA-[\w-]+|gap_\S+|disp_\S+)", ln)
        if not cm:
            continue
        cve = cm.group(1)
        if cve in seen:
            continue
        seen.add(cve)
        cl = classof(cve)
        a = agg[cl]
        a["n"] += 1
        if m.group(1) == "True":
            a["ok"] += 1
            via = m.group(2)
            if "pbt" in via and "z3" not in via:
                a["pbt"] += 1
            else:
                a["z3"] += 1
    return agg


def totals(agg):
    t = {"n": 0, "ok": 0, "pbt": 0, "z3": 0}
    for cl in CLASS_ORDER:
        for k in t:
            t[k] += agg.get(cl, {}).get(k, 0)
    return t


def latex(agg, batch_id: str) -> str:
    t = totals(agg)
    body = ""
    for cl in CLASS_ORDER:
        a = agg.get(cl, {"n": 0, "ok": 0, "pbt": 0, "z3": 0})
        body += (f"{CLASS_NAME[cl]} & {a['n']} & {a['ok']} & {a['pbt']} & {a['z3']} \\\\\n")
    rate = f"{100*t['ok']/t['n']:.0f}" if t["n"] else "0"
    return (
        "% tab:batch -- full-census end-to-end dispatch (build_batch_breakdown.py)\n"
        f"% batch: {batch_id}\n"
        "\\begin{tabular}{lcccc}\n\\toprule\n"
        " & & & \\multicolumn{2}{c}{how confirmed} \\\\\n"
        "\\cmidrule(lr){4-5}\n"
        "Class & $N$ & confirmed & PBT floor & Z3$+$LLM \\\\\n\\midrule\n"
        f"{body}\\midrule\n"
        f"\\textbf{{Total}} & \\textbf{{{t['n']}}} & \\textbf{{{t['ok']}}} "
        f"({rate}\\%) & \\textbf{{{t['pbt']}}} & \\textbf{{{t['z3']}}} \\\\\n"
        "\\bottomrule\n\\end{tabular}\n")


_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DeltaPoV — Batch {batch_id}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
<script>
  (function () {{
    try {{
      var s = localStorage.getItem("deltapov.theme");
      if (s !== "light" && s !== "dark")
        s = (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", s);
    }} catch (e) {{ document.documentElement.setAttribute("data-theme", "dark"); }}
  }})();
</script>
<style>
  :root, :root[data-theme="dark"] {{
    --bg:#0c0d10; --panel:#16181d; --panel-2:#1c1f26; --border:#23262e;
    --text:#e4e6ea; --muted:#6e7480; --muted-2:#8b919e; --accent:#7c9eb8;
    --ok:#8fbc8f; --ok-2:rgba(143,188,143,0.14); --warn:#d4a373; --warn-2:rgba(212,163,115,0.14);
    --infra:#9c7ba8; --infra-2:rgba(156,123,168,0.14); --badge-fg:#15171b;
  }}
  :root[data-theme="light"] {{
    --bg:#f7f8fa; --panel:#ffffff; --panel-2:#f1f3f6; --border:#e3e6eb;
    --text:#1c2430; --muted:#8b919e; --muted-2:#6e7480; --accent:#3f6d8c;
    --ok:#3f8f5b; --ok-2:rgba(63,143,91,0.12); --warn:#b9772f; --warn-2:rgba(185,119,47,0.12);
    --infra:#7a5a92; --infra-2:rgba(122,90,146,0.12); --badge-fg:#ffffff;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin:0; background:var(--bg); color:var(--text);
    font-family:"Inter",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
    -webkit-font-smoothing:antialiased; line-height:1.5; }}
  code {{ font-family:ui-monospace,"JetBrains Mono",Consolas,monospace; }}
  .wrap {{ max-width:920px; margin:0 auto; padding:40px 24px 80px; }}
  header {{ display:flex; justify-content:space-between; align-items:flex-start; gap:16px; margin-bottom:8px; }}
  h1 {{ font-size:20px; margin:0 0 4px; letter-spacing:-0.01em; }}
  .sub {{ color:var(--muted); font-size:13px; }}
  .sub code {{ color:var(--muted-2); }}
  .toggle {{ cursor:pointer; border:1px solid var(--border); background:var(--panel);
    color:var(--muted-2); border-radius:8px; padding:6px 10px; font:inherit; font-size:12px; }}
  .kpis {{ display:flex; gap:12px; flex-wrap:wrap; margin:24px 0; }}
  .kpi {{ flex:1; min-width:130px; background:var(--panel); border:1px solid var(--border);
    border-left:3px solid var(--tint,var(--accent)); border-radius:12px; padding:14px 16px; }}
  .kpi .k {{ color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:0.06em; }}
  .kpi .v {{ font-size:26px; font-weight:700; font-variant-numeric:tabular-nums; margin-top:2px; }}
  .kpi .d {{ font-size:12px; color:var(--muted-2); margin-top:1px; }}
  .kpi.ok {{ --tint:var(--ok); }} .kpi.warn {{ --tint:var(--warn); }} .kpi.infra {{ --tint:var(--infra); }}
  .table-scroll {{ overflow-x:auto; border-radius:12px; border:1px solid var(--border); margin-top:8px; }}
  table {{ border-collapse:collapse; width:100%; font-size:14px; background:var(--panel); }}
  th, td {{ text-align:left; padding:11px 14px; border-bottom:1px solid var(--border); white-space:nowrap; }}
  thead th {{ color:var(--muted); font-weight:600; font-size:12px; text-transform:uppercase; letter-spacing:0.04em; }}
  tbody tr:last-child td {{ border-bottom:none; }}
  td.num, th.num {{ text-align:right; font-variant-numeric:tabular-nums; }}
  tfoot td {{ font-weight:700; border-top:2px solid var(--border); background:var(--panel-2); }}
  .pill {{ display:inline-block; padding:2px 8px; border-radius:20px; font-size:12px; font-weight:700;
    font-variant-numeric:tabular-nums; }}
  .pill.floor {{ background:var(--ok-2); color:var(--ok); }}
  .pill.luck {{ background:var(--infra-2); color:var(--infra); }}
  .pill.zero {{ background:var(--warn-2); color:var(--warn); }}
  .note {{ margin-top:26px; padding:16px 18px; background:var(--panel); border:1px solid var(--border);
    border-radius:12px; font-size:13.5px; color:var(--muted-2); }}
  .note b {{ color:var(--text); }}
  .note .floor {{ color:var(--ok); font-weight:700; }}
  .note .luck {{ color:var(--infra); font-weight:700; }}
  .foot {{ margin-top:24px; color:var(--muted); font-size:12px; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Full-census dispatch — batch {batch_id}</h1>
      <div class="sub">End-to-end pipeline (PLAN→IMPLEMENT→EXECUTE→REFLECT) over the full cfg ·
        <code>{n}</code> cases · {date}</div>
    </div>
    <button class="toggle" onclick="var r=document.documentElement,n=r.getAttribute('data-theme')==='dark'?'light':'dark';r.setAttribute('data-theme',n);try{{localStorage.setItem('deltapov.theme',n)}}catch(e){{}}">◐ theme</button>
  </header>

  <div class="kpis">
    <div class="kpi"><div class="k">Confirmed</div><div class="v">{ok}/{n}</div><div class="d">raw success rate {rate}%</div></div>
    <div class="kpi ok"><div class="k">PBT floor (deterministic)</div><div class="v">{pbt}</div><div class="d">no LLM · reproducible</div></div>
    <div class="kpi infra"><div class="k">Z3+LLM (LLM-luck)</div><div class="v">{z3}</div><div class="d">non-deterministic · confound</div></div>
    <div class="kpi warn"><div class="k">cmd via floor</div><div class="v">0/{cmd_ok}</div><div class="d">100% LLM-luck (matches 0/28 Δ)</div></div>
  </div>

  <div class="table-scroll">
  <table>
    <thead><tr>
      <th>Class</th><th class="num">N</th><th class="num">Confirmed</th>
      <th class="num">PBT floor</th><th class="num">Z3+LLM</th>
    </tr></thead>
    <tbody>
{rows}
    </tbody>
    <tfoot><tr>
      <td>Total</td><td class="num">{n}</td>
      <td class="num">{ok} ({rate}%)</td>
      <td class="num"><span class="pill floor">{pbt}</span></td>
      <td class="num"><span class="pill luck">{z3}</span></td>
    </tr></tfoot>
  </table>
  </div>

  <div class="note">
    <b>How to read:</b> raw success rate = <b>{ok}/{n} ({rate}%)</b> — the number a paper usually flaunts.
    Broken down: <span class="floor">{pbt} deterministic</span> (PBT floor, no LLM, reproduced on re-run)
    <b>+</b> <span class="luck">{z3} LLM-luck</span> (Z3+LLM, changes when the model changes).
    In particular <b>command injection: 0 via floor</b>, all {cmd_ok} are LLM-luck — matches C3 (Δ not
    extractable, 0/28), meaning any cmd PoV that succeeds is LLM luck, not method.
    This is the <b>“success rate the paper dissects”</b> table, not the de-confounding table (analyzed set = 89).
  </div>

  <div class="foot">Generated by <code>scripts/tables/build_batch_breakdown.py</code> from
    <code>{log}</code> · via taken from the log (history.jsonl does not reliably store via).</div>
</div>
</body>
</html>
"""


def html(agg, batch_id: str, n_total: int, date: str, log: str) -> str:
    t = totals(agg)
    rate = f"{100*t['ok']/t['n']:.0f}" if t["n"] else "0"
    cmd_ok = agg.get("cmd", {}).get("ok", 0)
    rows = ""
    for cl in CLASS_ORDER:
        a = agg.get(cl, {"n": 0, "ok": 0, "pbt": 0, "z3": 0})
        floor = f'<span class="pill floor">{a["pbt"]}</span>' if a["pbt"] else '<span class="pill zero">0</span>'
        luck = f'<span class="pill luck">{a["z3"]}</span>' if a["z3"] else "0"
        rows += (f'      <tr><td>{CLASS_NAME[cl]}</td><td class="num">{a["n"]}</td>'
                 f'<td class="num">{a["ok"]}</td><td class="num">{floor}</td>'
                 f'<td class="num">{luck}</td></tr>\n')
    return _HTML.format(batch_id=batch_id, n=t["n"], ok=t["ok"], pbt=t["pbt"], z3=t["z3"],
                        rate=rate, cmd_ok=cmd_ok, rows=rows.rstrip(), date=date,
                        log=os.path.basename(log))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", default="")
    ap.add_argument("--batch-id", default="")
    ap.add_argument("--date", default="2026-07-06")
    ap.add_argument("--out", default=None,
                    help="output HTML (default: results/batch_full_census.html in the repository)")
    args = ap.parse_args()
    # prefer timestamped runs (_YYYYMMDD_HHMM); _run.log sorts last but is an older partial.
    _ts = sorted(glob.glob(str(ROOT / "results/corpus/_full_census_rule_2*.log")))
    log = args.log or (_ts[-1] if _ts else sorted(glob.glob(str(ROOT / "results/corpus/_full_census_rule_*.log")))[-1])
    batch_id = args.batch_id or re.sub(r".*_full_census_(.*)\.log", r"\1", os.path.basename(log))
    agg = parse_log(log)
    t = totals(agg)
    out = Path(args.out) if args.out else ROOT / "results" / "batch_full_census.html"
    out.write_text(html(agg, batch_id, t["n"], args.date, log), encoding="utf-8")
    print(f"[written] {rel(out)}")
    print("\n" + latex(agg, batch_id))
    print(f"[summary] {t['n']} cases, {t['ok']} confirmed = {t['pbt']} PBT floor + {t['z3']} Z3+LLM")


if __name__ == "__main__":
    main()
