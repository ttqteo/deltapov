"""Label-free vulnerability-class inference from patch CODE alone (threat: advisory leakage).

The main pipeline picks the per-class PBT generator from the advisory's CWE
label, and that label could itself leak the answer. To check this, the
module assigns the class WITHOUT the advisory: it reads only the fix-commit
``patch.diff`` (the same patch-code input from which Delta is derived) and scores
it against sink/guard keyword signatures. ``ablation.py --label-free`` swaps this
inferred class in for ``sig.cwe`` before dispatch, so the structural floor can be
re-run with no advisory label in the loop.

Signal source = changed + context lines of ``patch.diff`` ONLY. Never the advisory
CWE, summary, title, or description. The oracle ``sink`` location is also off-limits
(it is ground truth). Run::

    python -m scripts.config.infer_class                 # agreement table vs advisory CWE
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from scripts._paths import ROOT

DATASET = Path("dataset") / "npm"
PILOT = ROOT / "results/corpus"

# Sink/guard signatures over patch CODE. Each class = list of (compiled regex, weight).
# Ordered strong->weak; command injection checked with high-specificity tokens so a
# regex ``.exec()`` for string matching does not masquerade as a shell sink.
_CMD = [
    (re.compile(r"\bchild_process\b"), 3),
    (re.compile(r"\bexecSync\b|\bexecFileSync\b|\bspawnSync\b"), 3),
    (re.compile(r"\bexecFile\b|\bspawn\b"), 2),
    (re.compile(r"\.exec\s*\(\s*(?:cmd|command|`|['\"])"), 2),   # exec( on a command string
    (re.compile(r"/[^/\n]*[;&`$|][^/\n]*/[gimsuy]*"), 2),       # shell-metachar denylist regex
    (re.compile(r"[;&`|]\s*\|\s*[;&`|]|\\\$\(|metachar|shell[\s_-]*escape|shell[\s_-]*quote"), 2),
    (re.compile(r"\beval\s*\(|\bvm\.runIn|new Function\s*\("), 2),
    (re.compile(r"\bargs\.push\b|\bsanitize.*arg|quote.*arg"), 1),
]
_PATH = [
    (re.compile(r"path\.(normalize|resolve|relative)\b"), 3),
    (re.compile(r"traversal|null[\s_-]*byte|%2e%2e|\\0|\\u0000"), 3),
    (re.compile(r"\.\.[\\/]|indexOf\(\s*['\"]\.\.['\"]"), 2),    # ../ literal or dotdot check
    (re.compile(r"\\\.\\\.|\.\.%2f|replace\([^)]*\.\.[^)]*\)"), 2),  # escaped dotdot in a strip regex
    (re.compile(r"startsWith\s*\(|slice\s*\(\s*0\s*,"), 1),
    (re.compile(r"\bfs\.(read|createReadStream|stat|access)\b|sendFile|serveStatic"), 2),
    (re.compile(r"allowPath|rootPath|requestPath|decodeURI|sanitizePath"), 2),
]
_PROTO = [
    (re.compile(r"__proto__"), 3),
    (re.compile(r"\bprototype\b|Object\.prototype|Object\.create\(\s*null"), 2),
    (re.compile(r"\bconstructor\b"), 2),
    (re.compile(r"hasOwnProperty|isValidKey|allowDangerous|prototypePollut"), 2),
    (re.compile(r"\bmerge|deepExtend|defaultsDeep|setWith|\bset\b.*path"), 1),
]
_SIGS = {"command-injection": _CMD, "path-traversal": _PATH, "proto-pollution": _PROTO}

# Class -> a representative CWE id (for swapping into sig.cwe so for_cwe() dispatches).
CLASS_CWE = {"proto-pollution": "CWE-1321", "path-traversal": "CWE-22",
             "command-injection": "CWE-78"}


def _changed_code(diff_text: str) -> str:
    """Patch CODE = added/removed/context lines, minus the +++/--- file headers and
    @@ hunk markers. This is the only signal; advisory text never enters."""
    out = []
    for ln in diff_text.splitlines():
        if ln.startswith(("+++", "---", "diff ", "index ", "@@", "old mode", "new mode")):
            continue
        if ln[:1] in "+- ":
            out.append(ln[1:])
        else:
            out.append(ln)
    return "\n".join(out)


def infer_class(diff_text: str) -> tuple[str, dict]:
    """Return (class, score_breakdown). ``unknown`` when no signature fires."""
    code = _changed_code(diff_text)
    scores: dict[str, int] = {}
    hits: dict[str, list[str]] = {}
    for cls, sigs in _SIGS.items():
        s = 0
        h = []
        for rx, w in sigs:
            m = rx.search(code)
            if m:
                s += w
                h.append(rx.pattern[:28])
        scores[cls] = s
        hits[cls] = h
    best = max(scores, key=scores.get)
    if scores[best] == 0:
        return "unknown", {"scores": scores, "hits": hits}
    return best, {"scores": scores, "hits": hits}


def infer_class_for_cve(cve_id: str) -> tuple[str, dict]:
    p = DATASET / cve_id / "patch.diff"
    if not p.exists():
        return "unknown", {"error": "no patch.diff"}
    return infer_class(p.read_text(encoding="utf-8", errors="replace"))


def _advisory_class(cve_id: str) -> str:
    """The advisory-derived class (ground truth for the agreement check ONLY)."""
    sig = PILOT / cve_id / "taint_signature.json"
    if sig.exists():
        cwe = json.loads(sig.read_text(encoding="utf-8")).get("cwe", "")
        from scripts.ablation import CLASS_NAME
        return CLASS_NAME.get(str(cwe), str(cwe))
    return "?"


def main() -> None:
    rows = json.load(open(ROOT / "results/ablation/L0.json", encoding="utf-8"))
    cves = [r["cve"] for r in rows]

    out, agree, struct_agree, struct_n = [], 0, 0, 0
    print("%-22s %-16s %-16s %-6s %s" % ("CVE", "advisory-class", "inferred", "match", "scores"))
    print("-" * 90)
    for c in sorted(cves):
        adv = _advisory_class(c)
        inf, info = infer_class_for_cve(c)
        m = "ok" if inf == adv else ("UNK" if inf == "unknown" else "DIFF")
        if inf == adv:
            agree += 1
        is_struct = adv in ("proto-pollution", "path-traversal")
        if is_struct:
            struct_n += 1
            if inf == adv:
                struct_agree += 1
        sc = info.get("scores", {})
        print("%-22s %-16s %-16s %-6s %s" % (
            c, adv, inf, m, {k: v for k, v in sc.items() if v}))
        out.append({"cve": c, "advisory_class": adv, "inferred_class": inf,
                    "match": inf == adv, "scores": sc})

    print(f"\nOverall agreement: {agree}/{len(cves)}")
    print(f"Structural-set agreement (the floor): {struct_agree}/{struct_n}")
    (ROOT / "results/ablation").mkdir(parents=True, exist_ok=True)
    (ROOT / "results/ablation/label_free_inference.json").write_text(
        json.dumps(out, indent=2), encoding="utf-8")
    print("[written] results/ablation/label_free_inference.json")


if __name__ == "__main__":
    main()
