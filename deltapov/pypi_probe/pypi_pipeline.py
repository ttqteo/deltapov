"""PyPI 4-phase PoV-synthesis pipeline demo (data-driven from a dataset/pypi entry).

  PLAN      : parse advisory.json + patch.diff -> Delta guard lines -> alphabet (DTE)
  IMPLEMENT : render a Hypothesis witness program from a vuln_type template (PBT)
  EXECUTE   : Docker sandbox (pip install pkg==version + run witness + CWE oracle)
  REFLECT   : verdict + patch-differential (PoV on vulnerable, blocked on fixed)

Host does PLAN+IMPLEMENT (no package touched); Docker does EXECUTE; host REFLECTs.
Usage: python -m deltapov.pypi_probe.pypi_pipeline <CVE-id>
"""
import json
import re
import subprocess
import sys
from pathlib import Path

from deltapov.dte.guard_idiom import GUARD_PY as _GUARD_PY

from deltapov.pypi_probe.witness_templates import TEMPLATES

DATASET = Path(__file__).resolve().parents[2] / "dataset" / "pypi"   # <repo root>/dataset/pypi

# Python-idiom guard regex.
# One predicate, two idioms: see deltapov/dte/guard_idiom.py. Re-exported here
# under this name because run_pipeline_funnel.py reads it as pp.GUARD_PY.
GUARD_PY = _GUARD_PY
DUNDER = re.compile(r"__\w+__")
# canonical class-pollution gateway alphabet: the standard gadget entry points a
# Python exploit-dev knows WITHOUT the patch. Two sub-families:
#  - attribute-walk gateways: __class__/__base(s)__/__mro__/__subclasses__/__dict__
#  - function-__globals__ gateways: any function-dunder carrying __globals__ reaches
#    module state (textbook sandbox escape). Probe deltapov/pypi_probe/results/deepdiff_dunder_probe.py
#    show the 8 attribute-only dunders all miss deepdiff (Opcode is a namedtuple, its
#    __init__ is a C method-wrapper w/ no __globals__) but __repr__ AND __str__ both
#    reach module-globals -- neither secret nor patch-only knowledge -- so the fair
#    canonical alphabet MUST include the function-dunder family. With it, deepdiff's
#    delta-blind succeeds too == the npm redundancy transfers (no reversal).
DUNDER_ALPHABET = ["__class__", "__init__", "__globals__", "__base__", "__bases__",
                   "__mro__", "__builtins__", "__subclasses__", "__dict__",
                   "__repr__", "__str__", "__call__", "__reduce__"]

# public entry API per package (synthesis fact, = npm introspection); demo set
ENTRY_API = {"pydash": "pydash.set_", "deepdiff": "deepdiff-delta",
             "mesop": "update_dataclass_from_json", "onnx": "ExternalDataInfo(TensorProto)",
             "django-unicorn": "_set_property_from_payload",
             "aiohttp": "add_static(follow_symlinks) TestClient",
             "flask-reuploaded": "UploadSet.save(name=..)"}


def bar(t): print("\n" + "=" * 70 + f"\n{t}\n" + "=" * 70)


# delta-blind alphabet: generic identifiers, NO dunder (ablation: knock out Delta)
BLIND_ALPHABET = ["shared", "value", "data", "config", "key", "name", "attr", "prop"]


def plan(entry, blind=False, blind_fair=False):
    adv = json.loads((entry / "advisory.json").read_text(encoding="utf-8"))
    diff = (entry / "patch.diff").read_text(encoding="utf-8", errors="replace")
    added = [l[1:].strip() for l in diff.splitlines()
             if l.startswith("+") and not l.startswith("+++")]
    guards = [l for l in added if GUARD_PY.search(l)]
    dunders = sorted({m for l in guards for m in DUNDER.findall(l)})
    print(f"  package      : {adv['package']}  (vuln {adv['version']} / fixed {adv['fixed_version']})")
    print(f"  vuln_type    : {adv['vuln_type']}  [{','.join(adv['cwe_ids'])}]")
    print(f"  Delta guards : {len(guards)} lines (Python-idiom regex)")
    for g in guards[:4]:
        print(f"       + {g[:70]}")
    if blind_fair:
        # FAIR delta-blind: the KNOWN canonical dunder gateway alphabet, WITHOUT any
        # patch info -- the counterpart of npm's canonical-gadget delta-blind (proto
        # keys). Tests whether the patch is needed once the blind generator is given the
        # class-pollution alphabet every Python attacker already knows, rather than the
        # dunder-free strawman. If this succeeds == delta-aware, Delta is redundant here
        # too, as on npm.
        alphabet = DUNDER_ALPHABET
        print(f"  K_Delta      : *** FAIR delta-blind: canonical dunder alphabet, NO patch {alphabet}")
    elif blind:
        alphabet = BLIND_ALPHABET
        print(f"  K_Delta      : *** DELTA-BLIND (no-dunder strawman): generic alphabet {alphabet}")
    else:
        # alphabet = dunder literals in guard UNION canonical gateway set
        alphabet = sorted(set(dunders) | set(DUNDER_ALPHABET)) if adv["vuln_type"] == "class_pollution" else dunders
        print(f"  K_Delta      : guard targets dunder-shape -> alphabet {alphabet}")
    return adv, alphabet


def implement(adv, alphabet):
    # package-specific witness first (custom entry API), else by vuln_type
    tmpl = TEMPLATES.get(adv["package"]) or TEMPLATES.get(adv["vuln_type"])
    if not tmpl:
        raise SystemExit(f"no witness template for {adv['package']}/{adv['vuln_type']}")
    sentinel = f"PYPI_POV_{adv['cve_id'].replace('-', '_')}"
    witness = tmpl % {"alphabet": json.dumps(alphabet), "sentinel": sentinel}
    print(f"  template     : {adv['vuln_type']}  ->  entry {ENTRY_API.get(adv['package'],'?')}")
    print(f"  witness LOC  : {len(witness.splitlines())}")
    return witness, sentinel


def execute(pkg, version, witness, label):
    """EXECUTE in Docker: pip install pkg==version + hypothesis, run witness on stdin."""
    cmd = ["docker", "run", "-i", "--rm", "python:3.11-slim", "sh", "-c",
           f"pip install --quiet {pkg}=={version} hypothesis 2>/dev/null && python -"]
    print(f"  [{label:10s}] docker run python:3.11-slim  pip install {pkg}=={version}")
    try:
        r = subprocess.run(cmd, input=witness, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return "TIMEOUT", ""
    out = r.stdout + r.stderr
    verdict = next((l.split("POV_RESULT:")[1].strip()
                    for l in out.splitlines() if "POV_RESULT:" in l), "NO_VERDICT")
    wline = next((l for l in out.splitlines() if "POV_WITNESS:" in l), "")
    for l in out.splitlines():
        if any(k in l for k in ("POV_WITNESS", "ORACLE", "POV_RESULT")):
            print(f"       | {l}")
    return verdict, wline


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    blind_fair = "--blind-fair" in sys.argv
    blind = "--blind" in sys.argv and not blind_fair
    cve = args[0] if args else "CVE-2023-26145"
    entry = DATASET / cve
    if not entry.exists():
        raise SystemExit(f"no entry {entry}")

    bar(f"PHASE 1 — PLAN (DTE: patch.diff -> Delta -> alphabet)   [{cve}]"
        + ("  [FAIR delta-blind]" if blind_fair else "  [DELTA-BLIND strawman]" if blind else ""))
    adv, alphabet = plan(entry, blind=blind, blind_fair=blind_fair)

    bar("PHASE 2 — IMPLEMENT (PBT: render Hypothesis witness from Delta)")
    witness, sentinel = implement(adv, alphabet)

    bar("PHASE 3 — EXECUTE (Docker sandbox + CWE oracle, patch-DIFFERENTIAL)")
    v_verdict, v_wit = execute(adv["package"], adv["version"], witness, "vulnerable")
    f_verdict, _ = execute(adv["package"], adv["fixed_version"], witness, "patched")

    bar("PHASE 4 — REFLECT (verdict + differential)")
    pov = v_verdict == "SUCCESS"
    blocked = f_verdict != "SUCCESS"
    print(f"  vulnerable {adv['version']:8s} : {v_verdict}   {v_wit.split('POV_WITNESS:')[-1].strip()}")
    print(f"  patched    {adv['fixed_version']:8s} : {f_verdict}")
    print(f"  PoV synthesized       : {pov}")
    print(f"  patch-differential    : {pov and blocked}  (PoV triggers on vuln, blocked on fix)")
    ok = pov and blocked
    print(f"\n  >>> PIPELINE VERDICT  : {'PoV CONFIRMED (oracle-validated, differential)' if ok else 'INCONCLUSIVE'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
