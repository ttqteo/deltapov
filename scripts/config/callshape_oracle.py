"""Ground-truth call-shape ORACLE for the localization ceiling ablation (L_loc_oracle).

Purpose (one toggle): give the PBT backend the *localization scaffold* — how the
real vulnerable export is invoked — taken from the package's own published PoC,
INSTEAD of the harness discovering / best-guessing it. The scaffold is only the
call SHAPE (export chain, invocation family, argument order, path encoding); the
dangerous key + payload still come from the method (delta_keys / canonical
gadget), so this measures "if reaching the sink were free, does the rest of the
method work" — an UPPER BOUND on passes, not a method success.

Source of ground truth = the SecBench.js per-entry PoC test file
``dataset/SecBench.js/prototype-pollution/<pkg>_<ver>/<pkg>.test.js`` (or a scoped
``<scope>-<name>_<ver>`` dir). These are the published exploits; parsing them is
NOT fabrication. The advisory ``oracle.json`` in dataset/npm/<id>/ carries
NO call-shape (only sink line + source), so it cannot be the source.

Extraction is DETERMINISTIC and CONSERVATIVE: a case whose PoC does not invoke a
package export as a single generic call (inlined function, file/async config,
single-arg factory, constructor-bound instance, merge-needs-options) is CENSORED
with a reason and the raw trigger line — never guessed. Censored cases drop out
of the L_loc_oracle sample (and are listed), so the ceiling is a conservative
lower bound on how many floor-misses are localization-limited.

Scaffold dimensions produced:
  api          export chain from the module ("set", "withInheritedProps.set",
               "object.deepSet", or null = call the default export directly)
  invocation   merge | merge_deep | dotpath_set   (property family)
  arg_order    for dotpath_set: order of {obj, path, val}
  path_style   string | array | array_of_arrays   ("object nesting" of the path)
Plus a diagnostic (NOT fed to the harness):
  oracle_target  global (PoC asserts on {}) | own (PoC asserts on the passed obj)
                 own => the PoC only shows own-property write; under the strict
                 global-{} oracle that is a true negative, not a localization gap.

CLI:  python -m scripts.config.callshape_oracle            # audit table for the frozen set
      python -m scripts.config.callshape_oracle --json     # + write callshape_table.json
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path


from scripts._paths import ROOT
from scripts._paths import rel
_SECBENCH = ROOT.parent / "dataset" / "SecBench.js"
_POC_CLASSES = ["prototype-pollution", "incubator"]

# Pollution tokens a path/payload references. `proto` appears in some array PoCs.
_POLL_TOKENS = ("__proto__", "constructor", "polluted", "proto")


def poc_dir(pkg: str, ver: str) -> Path | None:
    """Locate the SecBench PoC dir for (pkg, ver). Handles scoped packages
    (``@scope/name`` stored as ``scope-name_ver``) and a version drift (the
    SecBench materialised version can differ from the pipeline pin; the call-shape
    is version-independent for these APIs, so a same-package dir is accepted and
    the found version is reported for provenance)."""
    flat = pkg[1:].replace("/", "-") if pkg.startswith("@") else pkg
    for cls in _POC_CLASSES:
        base = _SECBENCH / cls
        if not base.is_dir():
            continue
        for name in (f"{pkg}_{ver}", f"{flat}_{ver}"):
            d = base / name
            if d.is_dir():
                return d
        # version drift: same package, any version
        cands = sorted([p for p in base.glob(f"{flat}_*") if p.is_dir()])
        if not cands and pkg != flat:
            cands = sorted([p for p in base.glob(f"{pkg}_*") if p.is_dir()])
        if cands:
            return cands[0]
    return None


def _poc_file(d: Path) -> Path | None:
    tests = sorted(d.glob("*.test.js"))
    if not tests:
        return None
    # Prefer a package-named test over a generic poc.test.js when both exist.
    named = [t for t in tests if t.name != "poc.test.js"]
    return (named or tests)[0]


def _strip_comments(src: str) -> str:
    src = re.sub(r"/\*[\s\S]*?\*/", " ", src)
    src = re.sub(r"(?m)//.*$", "", src)
    return src


def _requires(src: str) -> dict:
    """binding var -> package name. Destructured ``const {object} = require(p)``
    maps each destructured name to (pkg, member=name)."""
    out = {}
    for m in re.finditer(r"""(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)""", src):
        out[m.group(1)] = {"pkg": m.group(2), "member": None}
    for m in re.finditer(r"""(?:const|let|var)\s+\{([^}]+)\}\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)""", src):
        pkg = m.group(2)
        for name in (x.strip().split(":")[0].strip() for x in m.group(1).split(",")):
            if name:
                out[name] = {"pkg": pkg, "member": name}
    return out


def _simple_assigns(src: str) -> dict:
    """var -> its RHS text for simple ``X = <expr>;`` (payload / obj / path vars,
    resolved when classifying). Captures declared (const/let/var) AND bare
    reassignments (``obj = {};`` with no keyword — common in these PoCs)."""
    out = {}
    for m in re.finditer(r"""(?:const|let|var)\s+(\w+)\s*=\s*([^;]+);""", src):
        out.setdefault(m.group(1), m.group(2).strip())
    for m in re.finditer(r"""(?m)^\s*(\w+)\s*=\s*([^;=][^;]*);""", src):
        out.setdefault(m.group(1), m.group(2).strip())
    return out


def _expand(expr: str, assigns: dict, depth: int = 2) -> str:
    """Substitute simple-assigned identifiers into an expression (for classifying
    args passed by name, e.g. hoek's ``JSON.parse(malicious_payload)`` or
    confinit's ``payload`` path var). Bounded depth; identity-safe."""
    if depth <= 0:
        return expr

    def repl(m):
        name = m.group(0)
        if name in assigns and assigns[name] != expr:
            return _expand(assigns[name], assigns, depth - 1)
        return name

    return re.sub(r"\b[A-Za-z_]\w*\b", repl, expr)


def _match_paren(src: str, open_idx: int) -> int:
    depth = 0
    i = open_idx
    in_str = None
    while i < len(src):
        c = src[i]
        if in_str:
            if c == in_str and src[i - 1] != "\\":
                in_str = None
        elif c in "'\"`":
            in_str = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _split_args(argstr: str) -> list:
    """Top-level comma split respecting (), [], {}, strings."""
    args, buf, depth, in_str = [], [], 0, None
    for i, c in enumerate(argstr):
        if in_str:
            buf.append(c)
            if c == in_str and argstr[i - 1] != "\\":
                in_str = None
            continue
        if c in "'\"`":
            in_str = c; buf.append(c); continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            args.append("".join(buf).strip()); buf = []
        else:
            buf.append(c)
    if "".join(buf).strip():
        args.append("".join(buf).strip())
    return args


def _find_trigger(src: str, binding: str):
    """Return (api_chain_or_None, [args], raw_call, post) for the pollution-causing
    call on ``binding`` (var itself or ``binding.<chain>``), or None. ``post`` is
    the source right after the closing paren (lets the caller spot a get-then-assign
    pattern ``setter(...).x = v`` that is not a generic setter). Picks the call
    whose args (after resolving vars) reference a pollution token; else the last."""
    assigns = _simple_assigns(src)
    candidates = []
    # binding used as callee: `binding(` or `binding.<chain>(`
    for m in re.finditer(r"\b" + re.escape(binding) + r"\b(\.[\w.]+)?\s*\(", src):
        chain = (m.group(1) or "")[1:] or None      # drop leading dot; '' -> None
        open_idx = src.index("(", m.end() - 1)
        close = _match_paren(src, open_idx)
        if close < 0:
            continue
        argstr = src[open_idx + 1:close]
        raw = src[m.start():close + 1]
        post = src[close + 1:close + 40]
        args = _split_args(argstr)
        resolved = " ".join(_expand(a, assigns) for a in args)
        has_tok = any(t in (argstr + " " + resolved) for t in _POLL_TOKENS)
        candidates.append((has_tok, chain, args, raw, post))
    if not candidates:
        return None
    for has_tok, chain, args, raw, post in candidates:
        if has_tok:
            return chain, args, raw, post
    _, chain, args, raw, post = candidates[-1]
    return chain, args, raw, post


def _oracle_target(src: str) -> str:
    """global if the PoC's success assertion is on a fresh {} literal; own if it
    asserts on a named variable (the object passed to the setter)."""
    # the confirming assertion: expect(<X>.polluted).toBe("yes"/"...") (non-undefined)
    m = None
    for mm in re.finditer(r"expect\(\s*([^)]*?)\.polluted\s*\)\s*\.toBe\(\s*([^)]+)\)", src):
        val = mm.group(2).strip().strip("'\"")
        if val != "undefined":
            m = mm
    if not m:
        return "unknown"
    subj = m.group(1).strip()
    return "global" if subj in ("{}", "({})") else "own"


def _is_obj_literal(a: str) -> bool:
    return a in ("{}", "({})") or bool(re.fullmatch(r"\{\s*\}", a))


def _path_style(a: str) -> str | None:
    """Classify a dotpath path argument. Returns None if not a path arg."""
    s = a.strip()
    if (s.startswith("'") or s.startswith('"')) and any(t in s for t in _POLL_TOKENS):
        return "string"
    if s.startswith("["):
        inner = _split_args(s[1:-1])
        # array_of_arrays if any element is itself an array (object-path/jsonpointer)
        if any(e.strip().startswith("[") for e in inner):
            return "array_of_arrays"
        return "array"
    return None


def _is_primitive_val(a: str) -> bool:
    """A concrete value literal (not a dotted/array path): a quoted non-path
    string, a number, or a boolean."""
    s = a.strip()
    if re.fullmatch(r"""(['"]).*\1""", s) and _path_style(s) != "string":
        return True
    return bool(re.fullmatch(r"-?\d+(?:\.\d+)?|true|false", s))


def _classify(chain, args, assigns) -> dict:
    """Map (api chain, args) -> supported scaffold or a censor reason. Arguments
    passed by name are expanded first so ``payload`` / ``malicious_payload`` /
    ``obj`` resolve to their literals."""
    exp = [_expand(a, assigns) for a in args]

    # ---- dotpath_set: an obj slot, a path slot (string/array w/ token), a val slot
    path_idx = next((i for i, a in enumerate(exp) if _path_style(a)), None)
    if path_idx is not None:
        if len(args) != 3:
            return {"censor": f"dotpath: expected 3 args (obj,path,val), got {len(args)}"}
        others = [i for i in range(3) if i != path_idx]
        obj_ids = [i for i in others if _is_obj_literal(exp[i])]
        val_ids = [i for i in others if _is_primitive_val(exp[i])]
        # exactly one object-literal (the target) and the remaining slot the value.
        if len(obj_ids) != 1:
            return {"censor": f"dotpath: cannot disambiguate object slot "
                              f"({len(obj_ids)} object-literal args)"}
        obj_idx = obj_ids[0]
        val_idx = next(i for i in others if i != obj_idx)
        if not (_is_primitive_val(exp[val_idx]) or _is_obj_literal(exp[val_idx])):
            return {"censor": f"dotpath: value slot '{args[val_idx]}' not a literal"}
        slot = {obj_idx: "obj", path_idx: "path", val_idx: "val"}
        return {"invocation": "dotpath_set", "api": chain,
                "arg_order": [slot[i] for i in range(3)],
                "path_style": _path_style(exp[path_idx])}

    # ---- merge / merge_deep: recv {} + source payload (object/JSON.parse w/ token)
    lead_deep = len(args) >= 1 and args[0].strip() in ("true", "!0")
    core_exp = exp[1:] if lead_deep else exp[:]
    src_has_payload = any(
        ("__proto__" in r or "constructor" in r) and ("{" in r or "JSON.parse" in r)
        for r in core_exp)
    if src_has_payload:
        if len(core_exp) != 2:
            return {"censor": f"merge: needs exactly (recv, source); got {len(core_exp)} "
                              f"core args (options/extra arg unsupported)"}
        if not _is_obj_literal(core_exp[0]):
            return {"censor": "merge: first (receiver) arg is not an object literal"}
        return {"invocation": "merge_deep" if lead_deep else "merge", "api": chain,
                "arg_order": None, "path_style": None}

    return {"censor": "no supported call-shape (single-arg factory / file / inline / options)"}


def extract_callshape(cve: str, pkg: str, ver: str) -> dict:
    """Extract the localization scaffold for one entry. Always returns a record;
    ``censor_reason`` is set (and scaffold fields None) when it cannot be produced
    without guessing."""
    rec = {"cve": cve, "pkg": pkg, "ver": ver, "poc_file": None, "poc_call": None,
           "api": None, "invocation": None, "arg_order": None, "path_style": None,
           "oracle_target": None, "censor_reason": None}
    d = poc_dir(pkg, ver)
    if d is None:
        rec["censor_reason"] = "no SecBench PoC dir for package"
        return rec
    f = _poc_file(d)
    if f is None:
        rec["censor_reason"] = f"no *.test.js in {d.name}"
        return rec
    rec["poc_file"] = str(f.relative_to(_SECBENCH.parent.parent)) if _SECBENCH.parent.parent in f.parents else str(f)
    rec["poc_ver"] = d.name.rsplit("_", 1)[-1]
    src = _strip_comments(f.read_text(encoding="utf-8", errors="replace"))
    reqs = _requires(src)
    assigns = _simple_assigns(src)
    rec["oracle_target"] = _oracle_target(src)
    # binding for the target package (match by pkg name)
    bindings = [v for v, info in reqs.items() if info["pkg"] == pkg]
    if not bindings:
        # a deep submodule import (e.g. objection/lib/utils/objectUtils) is a
        # localization dimension (module subpath) the top-level scaffold can't feed.
        sub = [info["pkg"] for info in reqs.values()
               if info["pkg"].split("/")[0].lstrip("@") == pkg.split("/")[-1].lstrip("@")
               and "/" in info["pkg"].lstrip("@")]
        if sub:
            rec["censor_reason"] = f"PoC imports a package submodule ({sub[0]}), not the top-level export"
            return rec
    if not bindings:
        # fall back: any binding whose pkg endswith the name (scoped / drift)
        base = pkg.split("/")[-1]
        bindings = [v for v, info in reqs.items() if info["pkg"].split("/")[-1] == base]
    if not bindings:
        rec["censor_reason"] = "PoC does not require() the package (inlined/other)"
        return rec
    trig = None
    for b in bindings:
        info = reqs[b]
        t = _find_trigger(src, b)
        if t:
            chain, args, raw, post = t
            # destructured member prefixes the api chain (object.deepSet)
            if info["member"]:
                chain = info["member"] + ("." + chain if chain else "")
            trig = (chain, args, raw, post)
            break
    if not trig:
        rec["censor_reason"] = "no pollution-causing call on the package binding"
        return rec
    chain, args, raw, post = trig
    rec["poc_call"] = re.sub(r"\s+", " ", raw).strip()
    # get-then-assign (setter(...).x = v) pollutes via the RETURN, not the call
    # args — not a generic (obj, path, val) setter scaffold.
    if re.match(r"\s*\.\s*\w+\s*=", post):
        rec["censor_reason"] = "get-then-assign pattern (pollutes the call's return value, not a setter)"
        return rec
    cls = _classify(chain, args, assigns)
    if "censor" in cls:
        rec["censor_reason"] = cls["censor"]
        return rec
    rec.update({"api": cls["api"], "invocation": cls["invocation"],
                "arg_order": cls["arg_order"], "path_style": cls["path_style"]})
    return rec


def scaffold_for_case(cve: str, pkg: str, ver: str) -> dict:
    """Call-shape scaffold rec for one case. Prefers the shipped, deterministic
    ``callshape_table.json`` (so reproduction needs no SecBench.js source tree,
    e.g. in the anonymized artifact bundle); falls back to a live
    ``extract_callshape`` when the table is absent or lacks the case."""
    table = ROOT / "results/eval/loc_oracle/callshape_table.json"
    if table.exists():
        for r in json.loads(table.read_text(encoding="utf-8")):
            if r.get("cve") == cve:
                return r
    return extract_callshape(cve, pkg, ver)


# --- introspection the ablation harness feeds into build_generator_spec ---------
def oracle_introspection(rec: dict, version: str) -> dict | None:
    """Turn an extracted scaffold into the ``introspection`` dict the proto
    strategy reads. Returns None for a censored record. Only call-shape keys are
    set; version pins the sandbox image (same as L0)."""
    if rec.get("censor_reason"):
        return None
    intro = {"version": version, "invocation": rec["invocation"]}
    if rec.get("api"):
        intro["api"] = rec["api"]
    if rec.get("arg_order"):
        intro["dotpath_arg_order"] = rec["arg_order"]
    if rec.get("path_style"):
        intro["path_style"] = rec["path_style"]
    return intro


# ======================================================================
# command-injection branch (localization oracle for the repair arms)
# ======================================================================
# Proto's scaffold is four flat dimensions; command injection needs the
# *invocation envelope* (constructor + method chain, options-object field,
# array element) because the tainted string reaches child_process.exec through
# a package-specific call, not a generic setter. We slice the trigger call from
# the SecBench PoC, replacing the canary string literal (``touch <pkg>``) with a
# ``__DTPAY__`` placeholder, so the localized replay reproduces the exact
# published call-shape and only the payload varies. No entrypoint is invented.

_CMD_CLASS = "command-injection"
# a JS string literal (single/double/back-tick) whose body mentions ``touch`` —
# the SecBench canary. The body may contain the OTHER quote characters (growl's
# double-quoted payload embeds backticks; pdf-image's single-quoted payload embeds
# a double quote), so the exclusion is only the delimiter itself (``(?!\1).``),
# never all three quote types. re.S so a payload spanning a newline still matches.
_CANARY_RE = re.compile(r"""(['"`])((?:\\.|(?!\1).)*?touch(?:(?!\1).)*?)\1""", re.S)


def cmd_poc_dir(pkg: str, ver: str):
    """SecBench command-injection PoC dir for (pkg, ver); tolerant of version drift
    (call-shape is version-independent) and scoped names."""
    flat = pkg[1:].replace("/", "-") if pkg.startswith("@") else pkg
    base = _SECBENCH / _CMD_CLASS
    if not base.is_dir():
        return None
    for name in (f"{pkg}_{ver}", f"{flat}_{ver}"):
        d = base / name
        if d.is_dir():
            return d
    cands = sorted([p for p in base.glob(f"{flat}_*") if p.is_dir()])
    if not cands and pkg != flat:
        cands = sorted([p for p in base.glob(f"{pkg}_*") if p.is_dir()])
    return cands[0] if cands else None


def _find_canary(src: str):
    """Return (literal_text, inner_text) of the first string literal mentioning
    ``touch`` (quotes kept so it can be located and replaced verbatim), or
    (None, None)."""
    m = _CANARY_RE.search(src)
    if not m:
        return None, None
    return m.group(0), m.group(2)


def _split_statements(src: str) -> list:
    """Split JS into pieces on ``;`` at brace/paren/string depth 0 (best-effort,
    used only for best-effort api/envelope REPORTING, never for execution)."""
    out, buf, depth, in_str = [], [], 0, None
    for i, c in enumerate(src):
        if in_str:
            buf.append(c)
            if c == in_str and src[i - 1] != "\\":
                in_str = None
        elif c in "'\"`":
            in_str = c; buf.append(c)
        elif c in "([{":
            depth += 1; buf.append(c)
        elif c in ")]}":
            depth -= 1; buf.append(c)
        elif c == ";" and depth == 0:
            out.append("".join(buf).strip()); buf = []
        else:
            buf.append(c)
    if "".join(buf).strip():
        out.append("".join(buf).strip())
    return [s for s in out if s]


def _report_fields(src: str, pkg: str, canary_lit: str) -> dict:
    """Best-effort {api, tainted_arg_index, tainted_envelope, needs_ctor} for the
    outcome table. Derived from the PoC trigger line; NOT used to execute (the
    verbatim PoC body is what runs), so an imperfect parse only degrades the
    label, never the measurement."""
    out = {"api": None, "tainted_arg_index": None, "tainted_envelope": "bare",
           "needs_ctor": bool(re.search(r"\bnew\s+\w", src))}
    # resolve a tainted var to its RHS so the canary appears at the call site
    line = None
    for s in _split_statements(src):
        if canary_lit in s:
            line = s; break
    if line is None:
        return out
    # inline `V = <canary...>` then find V's use
    m = re.match(r"^\s*(?:const|let|var)?\s*(\w+)\s*=\s*(.+)$", line, re.S)
    if m and canary_lit in m.group(2) and not re.search(r"\(", m.group(2).split(canary_lit)[0][-3:]):
        # bare assignment of the canary to a var; find the use line
        var = m.group(1)
        for s in _split_statements(src):
            if re.search(r"\b" + re.escape(var) + r"\b", s) and not re.match(
                    r"^\s*(?:const|let|var)?\s*" + re.escape(var) + r"\s*=", s):
                line = s.replace(var, canary_lit); break
    # api = method invoked on the package binding or a constructed instance
    am = re.search(r"\.\s*(\w+)\s*\(", line)
    if am:
        out["api"] = am.group(1)
    # envelope around the canary
    seg = line[max(0, line.find(canary_lit) - 40):line.find(canary_lit) + 12]
    if re.search(r"\[[^\]]*$", seg):
        out["tainted_envelope"] = "array"
    elif re.search(r"[{,]\s*[\w'\"]+\s*:\s*(?:\[[^\]]*)?$", seg):
        out["tainted_envelope"] = "object_field"
    return out


def extract_cmd_callshape(cve: str, pkg: str, ver: str) -> dict:
    """Command-injection localization scaffold for one entry.

    The executable artifact is the SecBench PoC body VERBATIM, with the single
    canary string literal (``touch <pkg>``) replaced by a ``__DTPAY__`` reference
    that the localized harness binds to the method's metachar payload. Nothing in
    the call-shape is reconstructed or invented — the exact published invocation
    (constructor + method chain, options-object field, array element, callback) is
    reproduced, only the payload varies. The harness supplies jest shims
    (``test`` / ``expect`` / ``done`` as no-ops) so the PoC runs outside jest.

    ``report`` fields (api / envelope / needs_ctor) are a best-effort label for
    the outcome table; they never drive execution. Censored only when no canary
    literal is present (then no localization scaffold exists)."""
    rec = {"cve": cve, "pkg": pkg, "ver": ver, "poc_file": None, "poc_body": None,
           "canary": None, "api": None, "tainted_arg_index": None,
           "tainted_envelope": None, "needs_ctor": False, "censor_reason": None}
    d = cmd_poc_dir(pkg, ver)
    if d is None:
        rec["censor_reason"] = "no SecBench command-injection PoC dir"; return rec
    f = _poc_file(d)
    if f is None:
        rec["censor_reason"] = f"no *.test.js in {d.name}"; return rec
    rec["poc_file"] = (str(f.relative_to(_SECBENCH.parent.parent))
                       if _SECBENCH.parent.parent in f.parents else str(f))
    rec["poc_ver"] = d.name.rsplit("_", 1)[-1]
    src = _strip_comments(f.read_text(encoding="utf-8", errors="replace"))

    canary_lit, _ = _find_canary(src)
    if not canary_lit:
        rec["censor_reason"] = "no touch-canary literal in PoC"; return rec

    # the ONE substitution: canary string literal -> __DTPAY__ (a bound identifier)
    poc_body = src.replace(canary_lit, "__DTPAY__")
    if "__DTPAY__" not in poc_body:
        rec["censor_reason"] = "canary substitution failed"; return rec

    rep = _report_fields(src, pkg, canary_lit)
    rec.update(rep)
    rec["canary"] = canary_lit
    rec["poc_body"] = poc_body
    # short human-readable trigger line for the audit table
    trig = next((s for s in _split_statements(poc_body) if "__DTPAY__" in s), None)
    rec["poc_call"] = re.sub(r"\s+", " ", trig)[:200] if trig else None
    return rec



def _frozen_set() -> list:
    p = ROOT / "results/eval/loc_oracle/case_set_proto.txt"
    rows = []
    for ln in p.read_text(encoding="utf-8").splitlines():
        if ln.strip() and not ln.startswith("#"):
            cve, pkg, ver, reason = ln.split("\t")
            rows.append((cve, pkg, ver, reason))
    return rows


def main() -> None:
    write_json = "--json" in sys.argv
    rows = _frozen_set()
    recs = [extract_callshape(cve, pkg, ver) for cve, pkg, ver, _ in rows]
    reason = {cve: r for cve, _, _, r in rows}

    print(f"{'CVE':22} {'pkg':22} {'L0_reason':22} {'inv':11} {'api':22} "
          f"{'order':16} {'path':16} {'oracle':7}")
    print("-" * 150)
    for r in recs:
        cens = f"CENSORED: {r['censor_reason']}" if r["censor_reason"] else ""
        print(f"{r['cve']:22} {r['pkg']:22} {reason[r['cve']][:22]:22} "
              f"{(r['invocation'] or '-'):11} {(r['api'] or '(default)'):22} "
              f"{str(r['arg_order'] or '-'):16} {str(r['path_style'] or '-'):16} "
              f"{(r['oracle_target'] or '-'):7} {cens}")

    usable = [r for r in recs if not r["censor_reason"]]
    censored = [r for r in recs if r["censor_reason"]]
    own = [r for r in usable if r["oracle_target"] == "own"]
    print(f"\nusable scaffold: {len(usable)}/{len(recs)}   censored: {len(censored)}")
    print(f"  of usable, own-property PoC (predicted true-negative under global oracle): "
          f"{len(own)} -> {[r['cve'] for r in own]}")
    print(f"  censored: {[(r['cve'], r['censor_reason']) for r in censored]}")

    print("\n--- raw PoC trigger lines (audit: no fabrication) ---")
    for r in recs:
        print(f"  {r['cve']:22} {r.get('poc_call') or '(none / '+str(r['censor_reason'])+')'}")

    if write_json:
        out = ROOT / "results/eval/loc_oracle/callshape_table.json"
        out.write_text(json.dumps(recs, indent=2), encoding="utf-8")
        print(f"\n[written] {rel(out)}")
        cen = ROOT / "results/eval/loc_oracle/censored.json"
        cen.write_text(json.dumps(censored, indent=2), encoding="utf-8")
        print(f"[written] {rel(cen)}")


if __name__ == "__main__":
    main()
