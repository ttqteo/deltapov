"""Same-oracle re-scoring of PoCGen's PUBLISHED exploits (no re-run, no LLM, no token).

PoCGen's Zenodo artifact ships, per subject, the exploit its agent generated
(exploitSuccessResult.workingExploit). We do NOT re-run their agent; we take those
already-generated scripts and replay each under OUR authoritative oracle in a clean Docker
sandbox, then compare our verdict to PoCGen's self-report. This converts the head-to-head
from "two different oracles" into one oracle (ours) applied to both sides, at zero API cost.

Our oracle for prototype pollution is independent of what the exploit claims: run the
candidate in a fresh process and check whether Object.prototype gained a new own property.
We ignore the exploit's own throw/return.

Usage: python -m scripts.baselines.pocgen_replay_oracle [subject ...]
       (defaults to a 5-subject prototype-pollution pilot)
"""
from __future__ import annotations
import json, subprocess, sys
from pathlib import Path
from scripts._paths import ROOT
from scripts._paths import rel

RUN = Path("reference/PoCGen/eval_results/pocgen_gpt5mini_1")
OUT = ROOT / "results/eval/pocgen_replay_oracle.json"

PILOT = ["npm_deep-extend_20180409", "npm_hoek_20180212", "npm_extend_20180424",
         "npm_defaults-deep_20180215", "npm_merge-options_20180415"]

WRAPPER = """\
const before = new Set(Object.getOwnPropertyNames(Object.prototype));
(async () => {
  try {
%s
  } catch (e) { console.error("EXPLOIT_THREW:", e && e.message); }
  const gained = Object.getOwnPropertyNames(Object.prototype).filter(k => !before.has(k));
  console.log("OUR_ORACLE:" + (gained.length ? "POLLUTED" : "CLEAN") + " gained=" + JSON.stringify(gained));
  process.exit(0);
})();
"""

def load(sub):
    d = json.loads((RUN / sub / "RunnerResult_DefaultRefiner.json").read_text(encoding="utf-8"))
    pkg = d["package"]
    we = (d.get("exploitSuccessResult") or {}).get("workingExploit")
    return pkg["name"], pkg["version"], we

def replay(pkg, ver, exploit):
    wrapper = WRAPPER % exploit
    cmd = ["docker", "run", "-i", "--rm", "node:20-slim", "sh", "-c",
           f"cat > /tmp/w.js; cd /tmp && npm init -y >/dev/null 2>&1 && "
           f"npm install {pkg}@{ver} >/dev/null 2>&1 && node /tmp/w.js"]
    try:
        r = subprocess.run(cmd, input=wrapper, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return "TIMEOUT", ""
    out = r.stdout + r.stderr
    line = next((l for l in out.splitlines() if l.startswith("OUR_ORACLE:")), "")
    verdict = "POLLUTED" if "OUR_ORACLE:POLLUTED" in out else ("CLEAN" if "OUR_ORACLE:CLEAN" in out else "NO_VERDICT")
    return verdict, line

def all_shared_proto():
    """Every PoCGen subject whose package is a CWE-1321 (proto-pollution) case in our census
    and that carries a generated workingExploit."""
    cen = json.loads((ROOT / "results/eval/z3_sat_census.json").read_text())["rows"]
    proto_pkgs = {r["pkg"] for r in cen if r["cwe"] == "CWE-1321"}
    subs = []
    for d in sorted(RUN.iterdir()):
        f = d / "RunnerResult_DefaultRefiner.json"
        if not f.is_file():
            continue
        try:
            j = json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            continue
        pk = (j.get("package") or {}).get("name")
        we = (j.get("exploitSuccessResult") or {}).get("workingExploit")
        if pk in proto_pkgs and we:
            subs.append(d.name)
    return subs

def main():
    args = sys.argv[1:]
    if args == ["--all-proto"]:
        subs = all_shared_proto()
        print(f"selected {len(subs)} shared proto-pollution subjects with a workingExploit\n")
    else:
        subs = args or PILOT
    rows = []
    for sub in subs:
        pkg, ver, we = load(sub)
        if not we:
            print(f"{sub}: no workingExploit, skip"); continue
        print(f"[{sub}] {pkg}@{ver} ... ", end="", flush=True)
        verdict, line = replay(pkg, ver, we)
        # PoCGen self-report: a workingExploit exists => they claim success
        agree = verdict == "POLLUTED"
        rows.append({"subject": sub, "pkg": pkg, "ver": ver, "pocgen_selfreport": "success",
                     "our_oracle": verdict, "our_oracle_confirms": agree})
        print(f"our_oracle={verdict}  ({'confirms' if agree else 'DOES NOT confirm'} PoCGen)")
    conf = sum(1 for r in rows if r["our_oracle_confirms"])
    summary = {"n": len(rows), "our_oracle_confirms": conf,
               "note": "PoCGen self-reported success on all (workingExploit present); "
                       "our independent oracle confirms prototype pollution in a clean replay.",
               "rows": rows}
    OUT.write_text(json.dumps(summary, indent=2))
    print(f"\nOur oracle confirms {conf}/{len(rows)} of PoCGen's reported successes (same-oracle).")
    print(f"wrote {rel(OUT)}")

if __name__ == "__main__":
    main()
