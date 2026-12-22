"""Command injection (CWE-77/78), PBT backend: generator unit tests (no Docker).

build_generator_spec biases the metachar domain toward shell metachars the
patch blacklist did NOT block (sub-case A metachar-swap);
build_replay_pov renders a deterministic exec PoV. Sub-case B (specific-string)
stays Z3 — not modelled here.
"""
from deltapov.dte.taint_signature import TaintSignature
from deltapov.synthesis.strategies.command_inject import CommandInjectionStrategy


def _sig(delta):
    return TaintSignature(cve_id="CVE-X", cwe="CWE-78", package="dns-sync", delta=delta)


def test_spec_biases_away_from_blacklisted_metachars():
    # dns-sync style: blacklist [;&|] -> bias toward the unblocked metachars
    spec = CommandInjectionStrategy().build_generator_spec(
        _sig(["if (/[;&|]/.test(host)) throw new Error()"]))
    assert set(spec["blocked_metachars"]) == {";", "|", "&"}
    assert ";" not in spec["metachar_domain"]
    assert "`" in spec["metachar_domain"] and "$(" in spec["metachar_domain"]
    assert spec["sub_case"] == "A_metachar_swap"
    assert spec["property_id"] == "command_injection_exec"


def test_spec_full_menu_when_no_blacklist():
    spec = CommandInjectionStrategy().build_generator_spec(_sig(["// no guard"]))
    assert spec["blocked_metachars"] == []
    assert ";" in spec["metachar_domain"]  # full menu


def test_spec_deterministic():
    s = CommandInjectionStrategy()
    sig = _sig(["if (/[;&|]/.test(host)) throw"])
    assert s.build_generator_spec(sig) == s.build_generator_spec(sig)


def test_build_replay_pov_separator_metachar():
    spec = {"cwe": "CWE-78", "target": {"package": "dns-sync", "api": "exec"}}
    pov = CommandInjectionStrategy().build_replay_pov(spec, {"metachar": ";"})
    assert "x;touch /tmp/deltapov_pwn" in pov
    assert 'require("dns-sync")' in pov
    assert "DELTAPOV_TRIGGERED" in pov


def test_build_replay_pov_substitution_forms_are_closed():
    s = CommandInjectionStrategy()
    spec = {"cwe": "CWE-78", "target": {"package": "p"}}
    assert "x`touch /tmp/deltapov_pwn`" in s.build_replay_pov(spec, {"metachar": "`"})
    assert "x$(touch /tmp/deltapov_pwn)" in s.build_replay_pov(spec, {"metachar": "$("})


def test_probe_pov_emits_reachability_json():
    strat = CommandInjectionStrategy()
    spec = strat.build_generator_spec(_sig(["// no guard"]))
    spec["target"] = {"package": "dns-sync", "api": "dnsSync"}
    js = strat.build_probe_pov(spec, {"metachar": ";"})
    # a single machine-readable diagnostic line, not just SUCCESS/no_trigger
    assert "DELTAPOV_PROBE" in js
    assert '"reached"' in js and '"threw"' in js and '"marker"' in js
    assert "dns-sync" in js and "dnsSync" in js
    # reached must be gated on the target being callable (guards against a
    # reached-always-true inversion that string-presence alone would miss).
    assert "typeof target === 'function'" in js


# --- call-shape auto-discovery: when target.api is unset and the module is
# not directly callable, resolve the SOLE function export as the command sink.
# Without this, loadCmdTarget/probe/replay call the module object -> never reach
# the sink -> a no_witness result that says nothing about the method. dns-sync exports only resolve().

def test_replay_pov_autodiscovers_sole_fn_export_when_no_api():
    s = CommandInjectionStrategy()
    spec = {"cwe": "CWE-78", "target": {"package": "dns-sync"}}   # no api
    js = s.build_replay_pov(spec, {"metachar": ";"})
    # the resolver must discover a function export, not call the bare module
    assert "Object.keys" in js and "filter" in js
    assert "==='function'" in js
    assert "x;touch /tmp/deltapov_pwn" in js                    # payload intact


def test_replay_pov_honors_explicit_api_over_discovery():
    s = CommandInjectionStrategy()
    spec = {"cwe": "CWE-78", "target": {"package": "dns-sync", "api": "resolve"}}
    js = s.build_replay_pov(spec, {"metachar": ";"})
    assert '"resolve"' in js                                      # explicit api honored


def test_probe_pov_autodiscovers_sole_fn_export_when_no_api():
    s = CommandInjectionStrategy()
    spec = {"cwe": "CWE-78", "target": {"package": "dns-sync"}}   # no api
    js = s.build_probe_pov(spec, {"metachar": ";"})
    assert "Object.keys" in js and "filter" in js
    assert "==='function'" in js
