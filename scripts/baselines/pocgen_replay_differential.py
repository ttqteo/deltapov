"""Turn the PoCGen same-oracle replay into a proper patch-DIFFERENTIAL.

Running an exploit only on the vulnerable version is not a full patch-differential oracle:
a script that assigns Object.prototype directly would also "pass" there. Only a fixed-version
replay refutes that cheat. We reuse the vulnerable-version verdicts (all 57 POLLUTED, from
pocgen_replay_oracle.json) and additionally replay each exploit on the package's FIXED
version; a genuine package exploit must be blocked there.

Fixed versions come from our dataset advisory.json (pkg -> fixed_version). Subjects with no
reliable fixed version (missing, or fixed <= vuln) are excluded from the differential
denominator and reported separately.

Usage: python -m scripts.baselines.pocgen_replay_differential
"""
from __future__ import annotations
import json, glob, subprocess, re
from pathlib import Path
from scripts._paths import ROOT
from scripts._paths import rel

RUN = Path("reference/PoCGen/eval_results/pocgen_gpt5mini_1")
VULN = ROOT / "results/eval/pocgen_replay_oracle.json"
OUT = ROOT / "results/eval/pocgen_replay_differential.json"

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

def semver_gt(a, b):
    """True if version a > version b (numeric dotted compare; non-numeric parts ignored)."""
    def parts(v):
        return [int(x) for x in re.findall(r"\d+", v)][:3]
    pa, pb = parts(a), parts(b)
    pa += [0] * (3 - len(pa)); pb += [0] * (3 - len(pb))
    return pa > pb

def fixed_map():
    m = {}
    for f in glob.glob(str(ROOT / "dataset/npm/*/advisory.json")):
        try:
            a = json.loads(Path(f).read_text(encoding="utf-8"))
        except Exception:
            continue
        pk = a.get("package") or a.get("pkg")
        if isinstance(pk, dict):
            pk = pk.get("name")
        fx = a.get("fixed_version") or a.get("fix_version") or a.get("patched_version")
        if pk and fx:
            m[pk] = fx
    return m

def replay(pkg, ver, exploit):
    wrapper = WRAPPER % exploit
    cmd = ["docker", "run", "-i", "--rm", "node:20-slim", "sh", "-c",
           f"cat > /tmp/w.js; cd /tmp && npm init -y >/dev/null 2>&1 && "
           f"npm install {pkg}@{ver} >/dev/null 2>&1 && node /tmp/w.js"]
    try:
        r = subprocess.run(cmd, input=wrapper, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    out = r.stdout + r.stderr
    return "POLLUTED" if "OUR_ORACLE:POLLUTED" in out else ("CLEAN" if "OUR_ORACLE:CLEAN" in out else "NO_VERDICT")

def main():
    fx = fixed_map()
    prev = {r["subject"]: r for r in json.loads(VULN.read_text())["rows"]
            if r.get("pocgen_vulntype") == "prototype-pollution"}
    rows = []
    for sub, r in prev.items():
        pkg, vver = r["pkg"], r["ver"]
        exploit = (json.loads((RUN / sub / "RunnerResult_DefaultRefiner.json").read_text(encoding="utf-8"))
                   ["exploitSuccessResult"]["workingExploit"])
        fver = fx.get(pkg)
        valid = bool(fver) and semver_gt(fver, vver)
        vuln_pollute = r["our_oracle"] == "POLLUTED"
        entry = {"subject": sub, "pkg": pkg, "vuln": vver, "fixed": fver,
                 "vuln_trigger": vuln_pollute, "fixed_version_usable": valid}
        if valid:
            fv = replay(pkg, fver, exploit)
            entry["fixed_oracle"] = fv
            entry["fixed_block"] = (fv == "CLEAN")
            entry["differential"] = vuln_pollute and (fv == "CLEAN")
            tag = f"fixed={fv} diff={'Y' if entry['differential'] else 'N'}"
        else:
            entry["fixed_oracle"] = None
            tag = f"NO reliable fixed ({fver})"
        rows.append(entry)
        print(f"[{pkg}@{vver} -> {fver}] vuln={'POLLUTED' if vuln_pollute else '?'}  {tag}", flush=True)

    usable = [r for r in rows if r["fixed_version_usable"]]
    vuln_trig = sum(1 for r in rows if r["vuln_trigger"])
    fixed_block = sum(1 for r in usable if r["fixed_block"])
    diff = sum(1 for r in usable if r["differential"])
    summary = {"n_proto": len(rows), "vuln_trigger": vuln_trig,
               "n_with_usable_fixed": len(usable), "fixed_block": fixed_block,
               "full_differential": diff,
               "excluded_no_fixed": [{"pkg": r["pkg"], "fixed": r["fixed"]}
                                     for r in rows if not r["fixed_version_usable"]],
               "rows": rows}
    OUT.write_text(json.dumps(summary, indent=2))
    print(f"\nvuln-trigger {vuln_trig}/{len(rows)}; of {len(usable)} with a usable fixed version, "
          f"fixed-block {fixed_block}, full differential {diff}.")
    print(f"wrote {rel(OUT)}")

if __name__ == "__main__":
    main()
