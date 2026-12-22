"""REFLECT phase tests — Docker-independent (escalation ladder + loop control
via a queue-backed fake runner)."""
import json

from deltapov.dte.taint_signature import TaintSignature
from deltapov.synthesis.strategies.proto_pollution import ProtoPollutionStrategy
from deltapov.synthesis import pbt_execute
from deltapov.synthesis.pbt_reflect import (
    reflect_adjustments, run_pbt_reflect, run_reflect_routed)
from deltapov.synthesis.strategies.path_traversal import PathTraversalStrategy
from deltapov.validator.docker_runner import SandboxResult


def _sig():
    return TaintSignature(
        cve_id="CVE-2019-10744", cwe="CWE-1321", package="lodash",
        delta=["if (key === 'constructor' && typeof object[key] === 'function') {"],
    )


def _sandbox(stdout="", stderr="", exit_code=0, timed_out=False):
    return SandboxResult(stdout=stdout, stderr=stderr, exit_code=exit_code,
                         duration_s=0.1, timed_out=timed_out)


def _line(payload: dict) -> str:
    return pbt_execute.WITNESS_MARKER + json.dumps(payload)


_FOUND = {"found": True, "witness": {"key": "constructor", "value": ""},
          "seed": 1, "numShrinks": 1, "numRuns": 4}
_NOPE = {"found": False, "seed": 1, "numRuns": 1000}


class _QueueRunner:
    """Returns canned SandboxResults in order, one per run() call."""

    def __init__(self, results):
        self._results = list(results)
        self.calls = []

    def run(self, script, package=None, version=None):
        self.calls.append(package)
        return self._results.pop(0)


# ---- reflect_adjustments (pure) ----

def test_adjustments_widen_keys_then_broaden_value():
    spec = {"key_domain": ["constructor", "function"], "value_domain": "string",
            "bias": {"delta_keys": 3, "random": 1}, "seed": 1}
    adj = reflect_adjustments(spec)
    # first: widen with canonical gadgets (dedup keeps constructor once)
    assert adj[0]["key_domain"] == ["constructor", "function", "__proto__", "prototype"]
    # second: broaden value domain
    assert any(a["value_domain"] == "anything" for a in adj)
    # original spec not mutated
    assert spec["key_domain"] == ["constructor", "function"]


def test_adjustments_empty_when_already_widened():
    spec = {"key_domain": ["__proto__", "constructor", "prototype"],
            "value_domain": "anything", "seed": 1}
    assert reflect_adjustments(spec) == []


def test_adjustments_widen_segments_for_path():
    # Path spec carries segment_domain (NOT key_domain): REFLECT must widen THAT.
    spec = {"cwe": "CWE-22", "segment_domain": ["../", "..\\"], "seed": 1}
    adj = reflect_adjustments(spec)
    assert len(adj) == 1
    widened = adj[0]["segment_domain"]
    assert widened[:2] == ["../", "..\\"]                  # originals kept, first
    assert "..%2f" in widened and "%2e%2e/" in widened     # canonical encodings added
    # never inject a proto field the path generator can't read (the inert-mutation bug)
    assert "key_domain" not in adj[0]
    assert spec["segment_domain"] == ["../", "..\\"]        # original not mutated


def test_adjustments_no_inert_key_domain_on_path():
    # Regression: the ladder once appended {**spec, "key_domain": gadgets} to EVERY
    # spec, so a path spec got an inert proto field and burned a round for nothing.
    spec = {"cwe": "CWE-22", "segment_domain": ["../"], "seed": 1}
    for a in reflect_adjustments(spec):
        assert "key_domain" not in a


def test_adjustments_widen_metachars_for_cmdinj():
    # cmd-inj spec carries metachar_domain (not key/segment): widen THAT.
    spec = {"cwe": "CWE-78", "metachar_domain": ["`", "$("], "seed": 1}
    adj = reflect_adjustments(spec)
    assert adj, "expected a widened metachar spec"
    widened = adj[0]["metachar_domain"]
    assert widened[:2] == ["`", "$("]           # originals kept, order stable
    assert "\n" in widened and ";" in widened     # canonical fallback added
    assert spec["metachar_domain"] == ["`", "$("]  # original not mutated


def test_adjustments_metachar_empty_when_already_full():
    full = [";", "|", "&", "`", "$(", "\n"]
    assert reflect_adjustments({"cwe": "CWE-78", "metachar_domain": full}) == []
    # complementary: a partial domain MUST widen to full — proves the branch runs
    # and the no-op above is the guard firing, not the branch being absent.
    partial = reflect_adjustments({"cwe": "CWE-78", "metachar_domain": [";"]})
    assert partial and partial[0]["metachar_domain"] == full


def test_canonical_metachars_matches_strategy_menu():
    # Drift guard: the local no-dep copy must equal the strategy's own menu.
    from deltapov.synthesis.strategies.command_inject import _SHELL_METACHARS
    from deltapov.synthesis.pbt_reflect import _CANONICAL_METACHARS
    assert _CANONICAL_METACHARS == _SHELL_METACHARS


# ---- run_pbt_reflect (queue runner) ----

def test_reflect_confirms_on_first_round():
    runner = _QueueRunner([_sandbox(stdout=_line(_FOUND))])
    v = run_pbt_reflect(_sig(), ProtoPollutionStrategy(), runner=runner)
    assert v.success is True
    assert v.extra["reflect_rounds"] == 1
    assert len(v.extra["reflect_trace"]) == 1


def test_reflect_escalates_then_confirms():
    runner = _QueueRunner([_sandbox(stdout=_line(_NOPE)),    # round 1: miss
                           _sandbox(stdout=_line(_FOUND))])  # round 2: widened hits
    v = run_pbt_reflect(_sig(), ProtoPollutionStrategy(), runner=runner)
    assert v.success is True
    assert v.extra["reflect_rounds"] == 2
    trace = v.extra["reflect_trace"]
    assert trace[0]["reason_code"] == "no_witness_in_domain"
    assert trace[1]["reason_code"] == "confirmed"
    # round 2 used the widened key domain
    assert "__proto__" in trace[1]["key_domain"]


def test_reflect_stops_on_infra_fail_no_escalation():
    runner = _QueueRunner([_sandbox(stderr="runner_error: daemon down", exit_code=-1)])
    v = run_pbt_reflect(_sig(), ProtoPollutionStrategy(), runner=runner)
    assert v.success is False
    assert v.extra["reflect_rounds"] == 1  # did NOT escalate an infra failure
    assert v.extra["reflect_trace"][0]["reason_code"] == "setup_error"


def test_reflect_exhausts_max_rounds():
    runner = _QueueRunner([_sandbox(stdout=_line(_NOPE)) for _ in range(5)])
    v = run_pbt_reflect(_sig(), ProtoPollutionStrategy(), runner=runner, max_rounds=3)
    assert v.success is False
    assert v.extra["reflect_rounds"] == 3


# ---- run_reflect_routed (reason-routed lever selection) ----

# Server never bound a port -> reachability miss carrying an export descriptor.
_NOLISTEN = {"found": False, "error": "server_start:server_no_listen",
             "exports": {"type": "function", "arity": 1, "params": ["options"]}}


def _path_sig():
    return TaintSignature(cve_id="CVE-2018-3715", cwe="CWE-22", package="somepkg")


def test_routed_domain_lever_on_plain_miss():
    # No server error -> route to the DOMAIN lever (widen, re-run, hit).
    runner = _QueueRunner([_sandbox(stdout=_line(_NOPE)),
                           _sandbox(stdout=_line(_FOUND))])
    v = run_reflect_routed(_sig(), ProtoPollutionStrategy(), runner=runner)
    assert v.success is True
    assert v.extra["reflect_levers"] == ["domain"]
    assert v.extra["reflect_rounds"] == 1


def test_routed_callshape_lever_on_server_no_listen():
    # server_no_listen + exports -> route to the CALL-SHAPE lever first.
    runner = _QueueRunner([_sandbox(stdout=_line(_NOLISTEN)),
                           _sandbox(stdout=_line(_FOUND))])
    v = run_reflect_routed(_path_sig(), PathTraversalStrategy(), runner=runner,
                           introspection={"call_shape": "http_server"})
    assert v.success is True
    assert v.extra["reflect_levers"][0].startswith("callshape")
    assert v.extra["reflect_rounds"] == 1


def test_routed_callshape_then_domain():
    # call-shape fixes reachability but still no witness -> THEN domain lever.
    runner = _QueueRunner([_sandbox(stdout=_line(_NOLISTEN)),  # base: not reachable
                           _sandbox(stdout=_line(_NOPE)),       # after start: reachable, no hit
                           _sandbox(stdout=_line(_FOUND))])     # domain widen: hit
    v = run_reflect_routed(_path_sig(), PathTraversalStrategy(), runner=runner,
                           introspection={"call_shape": "http_server"})
    assert v.success is True
    assert v.extra["reflect_levers"][0].startswith("callshape")
    assert v.extra["reflect_levers"][1] == "domain"
