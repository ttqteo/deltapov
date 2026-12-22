"""Localization oracle for the command-injection repair arms.

The generic ``mod[api](payload)`` call-shape the repair arms use reaches the shell
sink for only a minority of the corpus; the rest are censored not by the guard-delta
but by localization (the tainted string reaches ``child_process.exec`` through a
package-specific constructor / method / options-field / array-element call that a
generic single-argument invocation never produces). This module supplies the
ground-truth call-shape from the package's own published SecBench PoC — the exact
invocation, with ONLY the payload varied — so both repair arms reach the sink and
the guard-delta's necessity can be measured instead of left undetermined.

The PoC body is run VERBATIM (nothing reconstructed) under jest shims, with the
canary literal replaced by the harness-bound ``__DTPAY__`` payload. A hooked
``child_process`` records whether the shell sink was actually invoked (the
reachability signal), while the authoritative verdict stays the marker file
(identical oracle to build_replay_pov). A pass here is a localization CEILING — an
upper bound on "if reaching the sink were free" — never a method success.
"""
from __future__ import annotations

import json
import re

# The fixed metacharacter menu (identical to command_inject._SHELL_METACHARS): the
# blind arm sweeps all six; the patch-aware arm biases away from Δ-blocked ones.
MENU = [";", "|", "&", "`", "$(", "\n"]
MARKER = "/tmp/deltapov_pwn"


def _cmd_payload(metachar: str, marker_cmd: str) -> str:
    """Injecting payload: separators chain a new command; substitution forms are
    closed. Mirrors command_inject._cmd_payload so the localized sweep and the
    strategy agree on payload shape."""
    if metachar == "`":
        return "x`" + marker_cmd + "`"
    if metachar == "$(":
        return "x$(" + marker_cmd + ")"
    return "x" + metachar + marker_cmd


# Harness: jest shims + child_process hook + verbatim PoC body wrapped in runPoC,
# swept over a metachar list (each isolated: unlink, run, settle, record, unlink).
_HARNESS = r"""
const fs = require('fs');
const cp = require('child_process');
const M = @@MARKER@@;
const MENU = @@MENU@@;
const SETTLE = @@SETTLE@@;
let SINK = false, SINK_CMDS = [], PAYLOAD_SINK = false;
const __PAYMARK = 'touch ' + @@MARKER@@;
['exec','execSync','spawn','spawnSync','execFile','execFileSync'].forEach(function(fn){
  const orig = cp[fn]; if (!orig) return;
  cp[fn] = function(){
    SINK = true;
    try {
      // join argv (arg0 + any array arg) so payload-in-args is detected for
      // spawn/execFile too, not only the concatenated exec string.
      let joined = String(arguments[0]);
      if (Array.isArray(arguments[1])) joined += ' ' + arguments[1].join(' ');
      if (joined.indexOf(__PAYMARK) >= 0) PAYLOAD_SINK = true;   // payload reached the sink cmd
      SINK_CMDS.push(fn + ' :: ' + joined.slice(0, 90));
    } catch(e){}
    return orig.apply(cp, arguments);
  };
});
function cmdPayload(mc, marker){
  if (mc === '`') return 'x`' + marker + '`';
  if (mc === '$(') return 'x$(' + marker + ')';
  return 'x' + mc + marker;
}
// The PoC's OWN fs cleanup references the canary filename (e.g. unlink('./pkg'));
// our payload writes the marker elsewhere, so that cleanup throws ENOENT and would
// crash the process before the sink verdict. Shim the PoC-level fs to no-ops (the
// package's internal fs is untouched; the sink is child_process, not fs).
const __SAFEFS__ = new Proxy(require('fs'), { get: function(t, p){
  if (['unlink','unlinkSync','existsSync','writeFileSync','writeFile','mkdir','mkdirSync','rmSync','rmdirSync'].indexOf(p) >= 0)
    return function(){ return false; };
  return t[p];
} });
// jest shims so the verbatim PoC runs outside jest (chainable no-op, never throws)
const __ep = new Proxy(function(){ return __ep; }, { get: function(){ return function(){ return __ep; }; } });
global.expect = __ep;
global.test = function(name, fn){ try { return fn(function(){}); } catch(e){ return undefined; } };
global.it = global.test;
global.jest = { fn: function(){ return function(){}; }, mock: function(){}, spyOn: function(){ return { mockImplementation: function(){} }; } };
process.on('unhandledRejection', function(){});
async function runPoC(__DTPAY__){
%(body)s
}
(async () => {
  const hits = {};
  let reached = false, payloadReached = false, threw = null;
  for (const mc of MENU){
    SINK = false; PAYLOAD_SINK = false;
    try { fs.unlinkSync(M); } catch(e){}
    const payload = cmdPayload(mc, 'touch ' + M);
    try { await runPoC(payload); } catch(e){ threw = String(e && e.message || e); }
    await new Promise(function(r){ setTimeout(r, SETTLE); });
    if (SINK) reached = true;
    if (PAYLOAD_SINK) payloadReached = true;
    if (fs.existsSync(M)) hits[mc] = true;
    try { fs.unlinkSync(M); } catch(e){}
  }
  console.log('LOCORACLE' + JSON.stringify({
    hits: Object.keys(hits), reached: reached, payload_reached: payloadReached,
    threw: threw, sink_cmds: SINK_CMDS.slice(0, 6)
  }));
  // Force exit so a backgrounded child (e.g. a payload's `&` that leaves `npm view`
  // running under network=none) cannot hold the event loop open past the verdict.
  process.exit(0);
})();
"""


def render_localized_harness(poc_body: str, metachars, *, settle_ms: int = 1500) -> str:
    """Render the localized sweep harness for the given PoC body over ``metachars``.
    ``reached`` (from the child_process hook) is the localization signal; a
    metachar in ``hits`` fired the marker under the exact published call-shape."""
    # Route the PoC's own fs to the safe shim so its canary-file cleanup cannot
    # crash the run (the package's internal fs, required inside its own modules,
    # is not rewritten — only the PoC test file's top-level require).
    body = re.sub(r"""require\(\s*['"]fs['"]\s*\)""", "__SAFEFS__", poc_body)
    return (_HARNESS
            .replace("@@MARKER@@", json.dumps(MARKER))
            .replace("@@MENU@@", json.dumps(list(metachars)))
            .replace("@@SETTLE@@", str(int(settle_ms)))
            .replace("%(body)s", body))


_LOC_RE = re.compile(r"LOCORACLE(\{.*\})")


def parse_localized(stdout: str) -> dict | None:
    m = _LOC_RE.search(stdout or "")
    if not m:
        return None
    try:
        return json.loads(m.group(1))
    except (ValueError, TypeError):
        return None


def run_localized(runner, poc_body: str, metachars, version: str,
                  *, settle_ms: int = 1500) -> dict:
    """Run the localized sweep once (one container) over ``metachars``. Returns
    ``{hits, reached, threw, sink_cmds}`` or an ``error`` dict on infra failure."""
    from deltapov.validator.docker_runner import RunnerError
    harness = render_localized_harness(poc_body, metachars, settle_ms=settle_ms)
    try:
        res = runner.run(harness, package=None, version=version)
    except RunnerError as exc:
        return {"hits": [], "reached": False, "threw": f"runner_error: {exc}",
                "sink_cmds": [], "error": str(exc)[:120]}
    parsed = parse_localized((res.stdout or "") + "\n" + (res.stderr or ""))
    if parsed is None:
        return {"hits": [], "reached": False,
                "threw": (res.stderr or res.stdout or "")[:160] or "no_locoracle_line",
                "sink_cmds": [], "error": "harness_no_output"}
    return parsed


def make_localized_executor(runner, poc_body: str, version: str, *, settle_ms: int = 1500):
    """Build an ``executor(spec) -> _LocVerdict`` for the repair loop: it runs the
    localized sweep over ``spec['metachar_domain']`` (the current domain, widened by
    the LLM repair each round) and returns a verdict whose ``.success`` is a marker
    hit and whose ``reason_code`` distinguishes a genuine value miss
    (``no_witness_in_domain``, sink reached) from a localization/infra miss
    (``localization_miss``, sink never reached even with the PoC call-shape).

    Keeping the sink-reached distinction lets the repair loop's feedback tell a
    value problem (widen the metachar) from a reachability problem, and lets the
    reader separate a value-semantic true negative from an infra-censored one."""
    def executor(spec: dict):
        domain = list(spec.get("metachar_domain", MENU))
        out = run_localized(runner, poc_body, domain, version, settle_ms=settle_ms)
        return _LocVerdict(out, domain)
    return executor


def make_localized_probe_runner(runner, poc_body: str, version: str, *, settle_ms: int = 1500):
    """Reachability probe for the feedback loop (L_repair): reports whether the sink was
    reached under the localized call-shape (drives the loop's call-shape-vs-value
    hint). Localization is fixed here, so ``reached`` is stable across rounds."""
    def probe_runner(spec, witness):
        out = run_localized(runner, poc_body, [";"], version, settle_ms=settle_ms)
        # reached = the PAYLOAD reached a sink command line (not merely that some
        # unrelated sink ran), so the hint tells a value miss from a flow miss.
        return {"reached": bool(out.get("payload_reached")), "threw": out.get("threw"),
                "marker": bool(out.get("hits"))}
    return probe_runner


class _LocVerdict:
    """Minimal verdict compatible with run_witness_repair / run_blind_resample AND
    the ablation row-builder: exposes ``.success``, ``.failure_class``, ``.extra``
    (reason_code) plus the Verdict fields ablation.run_case reads (``.cwe`` etc.)."""
    cwe = "CWE-78"                 # command injection (the only class this path runs)
    duration_s = 0.0
    timed_out = False
    exit_code = 0

    def __init__(self, out: dict, domain):
        self.out = out
        hits = out.get("hits") or []
        self.success = bool(hits)
        self.failure_class = None if self.success else "no_witness"
        payload_reached = bool(out.get("payload_reached"))
        if self.success:
            reason = "confirmed"
        elif out.get("error"):
            reason = out.get("error")
        elif payload_reached:
            reason = "no_witness_in_domain"          # payload hit the sink, no metachar worked
        else:
            reason = "localization_miss"             # payload never reached the sink (flow/infra)
        self.extra = {"reason_code": reason, "hits": hits,
                      "reached": bool(out.get("reached")),
                      "payload_reached": payload_reached,
                      "sink_cmds": out.get("sink_cmds"), "domain": list(domain),
                      "threw": out.get("threw")}
