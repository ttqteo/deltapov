"""EXECUTE-phase tests — Docker-independent (witness parse + verdict mapping
+ glue with a fake runner). The real golden e2e (lodash in Docker) is a separate
gated test requiring a Docker daemon.
"""
import json

import pytest

from deltapov.dte.taint_signature import TaintSignature
from deltapov.synthesis.strategies.proto_pollution import ProtoPollutionStrategy
from deltapov.synthesis import pbt_execute
from deltapov.synthesis.pbt_execute import parse_witness, pbt_verdict, run_pbt_execute
from deltapov.validator.docker_runner import RunnerError, SandboxResult


def _sig():
    return TaintSignature(cve_id="CVE-2019-10744", cwe="CWE-1321",
                          package="lodash", delta=[])


def _sandbox(stdout="", stderr="", exit_code=0, timed_out=False, duration_s=0.1):
    return SandboxResult(stdout=stdout, stderr=stderr, exit_code=exit_code,
                         duration_s=duration_s, timed_out=timed_out)


def _witness_line(payload: dict) -> str:
    return pbt_execute.WITNESS_MARKER + json.dumps(payload)


class _FakeRunner:
    """Stand-in for DockerRunner: returns a canned result (or raises)."""

    def __init__(self, result=None, raise_exc=None):
        self._result = result
        self._raise = raise_exc
        self.calls = []

    def run(self, script, package=None, version=None):
        self.calls.append({"package": package, "version": version})
        if self._raise is not None:
            raise self._raise
        return self._result


# ---- parse_witness (pure) ----

def test_parse_witness_extracts_payload():
    payload = {"found": True, "witness": {"key": "__proto__", "value": "x"},
               "seed": 1, "numShrinks": 2, "numRuns": 100}
    out = "some package noise\n" + _witness_line(payload) + "\n"
    assert parse_witness(out) == payload


def test_parse_witness_none_when_absent():
    assert parse_witness("nothing here\nstill nothing") is None
    assert parse_witness("") is None
    assert parse_witness(None) is None


def test_parse_witness_skips_malformed_and_takes_last():
    good = {"found": False, "seed": 7, "numRuns": 1000}
    out = pbt_execute.WITNESS_MARKER + "{not json}\n" + _witness_line(good)
    assert parse_witness(out) == good


# ---- pbt_verdict (pure) — one assertion per reason_code ----

def test_verdict_confirmed():
    w = {"found": True, "witness": {"key": "constructor", "value": "x"}}
    v = pbt_verdict(_sig(), ProtoPollutionStrategy(), _sandbox(), w,
                    replay_confirmed=True)
    assert v.success is True
    assert v.extra["reason_code"] == "confirmed"
    assert v.failure_class is None


def test_verdict_witness_oracle_mismatch():
    w = {"found": True, "witness": {"key": "constructor", "value": "x"}}
    v = pbt_verdict(_sig(), ProtoPollutionStrategy(), _sandbox(), w,
                    replay_confirmed=False)
    assert v.success is False
    assert v.extra["reason_code"] == "witness_oracle_mismatch"


def test_verdict_no_witness_in_domain():
    w = {"found": False, "seed": 1, "numRuns": 1000}
    v = pbt_verdict(_sig(), ProtoPollutionStrategy(), _sandbox(), w,
                    replay_confirmed=None)
    assert v.success is False
    assert v.extra["reason_code"] == "no_witness_in_domain"
    assert v.failure_class == "pbt_no_witness"


def test_verdict_harness_error_when_no_witness_line():
    v = pbt_verdict(_sig(), ProtoPollutionStrategy(), _sandbox(exit_code=1), None,
                    replay_confirmed=None)
    assert v.success is False
    assert v.extra["reason_code"] == "harness_error"


def test_verdict_timeout():
    v = pbt_verdict(_sig(), ProtoPollutionStrategy(), _sandbox(timed_out=True), None,
                    replay_confirmed=None)
    assert v.extra["reason_code"] == "timeout"
    assert v.timed_out is True


def test_verdict_setup_error_on_runner_error_stderr():
    sb = _sandbox(stderr="runner_error: daemon down", exit_code=-1)
    v = pbt_verdict(_sig(), ProtoPollutionStrategy(), sb, None, replay_confirmed=None)
    assert v.extra["reason_code"] == "setup_error"


# ---- run_pbt_execute glue (fake runner; no Docker) ----

def test_run_pbt_execute_confirmed_path():
    payload = {"found": True, "witness": {"key": "__proto__", "value": "x"},
               "seed": 8821345, "numShrinks": 1, "numRuns": 50}
    runner = _FakeRunner(result=_sandbox(stdout=_witness_line(payload)))
    v = run_pbt_execute(_sig(), ProtoPollutionStrategy(), runner=runner)
    # ProtoPollutionStrategy has no build_replay_pov -> in-process trusted -> confirmed
    assert v.success is True
    assert v.extra["reason_code"] == "confirmed"
    # stage A ran against the real package name
    assert runner.calls[0]["package"] == "lodash"


def test_run_pbt_execute_no_witness_path():
    payload = {"found": False, "seed": 1, "numRuns": 1000}
    runner = _FakeRunner(result=_sandbox(stdout=_witness_line(payload)))
    v = run_pbt_execute(_sig(), ProtoPollutionStrategy(), runner=runner)
    assert v.success is False
    assert v.extra["reason_code"] == "no_witness_in_domain"


def test_run_pbt_execute_setup_error_on_runner_failure():
    runner = _FakeRunner(raise_exc=RunnerError("docker daemon unreachable"))
    v = run_pbt_execute(_sig(), ProtoPollutionStrategy(), runner=runner)
    assert v.success is False
    assert v.extra["reason_code"] == "setup_error"


def test_run_pbt_execute_rejects_strategy_without_pbt_backend():
    class _NoPbt:
        def cwe(self):
            return "CWE-999"
    with pytest.raises(ValueError, match="build_generator_spec"):
        run_pbt_execute(_sig(), _NoPbt(), runner=_FakeRunner())


# ---- persistence + unified-history backend tag ----

def test_run_pbt_execute_persists_artifacts_with_backend(tmp_path):
    payload = {"found": True, "witness": {"key": "__proto__", "value": "x"},
               "seed": 1, "numShrinks": 0, "numRuns": 3}
    runner = _FakeRunner(result=_sandbox(stdout=_witness_line(payload)))
    art = tmp_path / "CVE-2019-10744"
    run_pbt_execute(_sig(), ProtoPollutionStrategy(), runner=runner, artifacts_dir=art)

    spec = json.loads((art / "spec.json").read_text(encoding="utf-8"))
    assert "key_domain" in spec
    assert (art / "verdict.json").exists()
    summary = json.loads((art / "summary.json").read_text(encoding="utf-8"))
    assert summary["backend"] == "pbt"
    assert summary["success"] is True
    assert summary["reason_code"] == "confirmed"
    # PBT determinism evidence is in the summary;
    # no LLM field is present because the EXECUTE path is LLM-free.
    assert summary["pbt_runs"] == 3
    assert summary["pbt_shrinks"] == 0
    assert summary["pbt_witness_key"] == "__proto__"
    assert not any(k.startswith("llm_") for k in summary)
    # deterministic standalone PoV artifact is written
    assert (art / "pov.js").exists()


def test_build_replay_pov_deterministic_and_gadget_nesting():
    strat = ProtoPollutionStrategy()
    spec = {"cwe": "CWE-1321", "target": {"package": "lodash", "api": "defaultsDeep"}}
    a = strat.build_replay_pov(spec, {"key": "constructor", "value": ""})
    b = strat.build_replay_pov(spec, {"key": "constructor", "value": ""})
    assert a == b  # deterministic: same (spec, witness) -> same script
    assert 'require("lodash")' in a and "defaultsDeep" in a
    assert '"constructor": {"prototype"' in a  # constructor reaches proto via .prototype
    assert "DELTAPOV_TRIGGERED" in a
    # __proto__ must use JSON.parse (object-literal __proto__ is the proto setter)
    pp = strat.build_replay_pov(spec, {"key": "__proto__", "value": ""})
    assert "JSON.parse" in pp


def test_build_replay_pov_path_based_shapes():
    strat = ProtoPollutionStrategy()
    dp = {"cwe": "CWE-1321", "target": {"package": "dot-prop", "api": "set"},
          "property_id": "proto_pollution_dotpath"}
    pov = strat.build_replay_pov(dp, {"key": "__proto__", "value": ""})
    assert 'target({}, "__proto__._dt_pov_canary", true)' in pov  # set(obj, path, v)
    uf = {"cwe": "CWE-1321", "target": {"package": "safe-flat", "api": "unflatten"},
          "property_id": "proto_pollution_unflatten"}
    pov2 = strat.build_replay_pov(uf, {"key": "constructor", "value": ""})
    assert '"constructor.prototype._dt_pov_canary"' in pov2  # unflatten({path: v})


def test_run_pbt_execute_appends_backend_tagged_history_row(tmp_path):
    from deltapov.observability.recorder import RunRecorder

    payload = {"found": True, "witness": {"key": "__proto__", "value": "x"}}
    runner = _FakeRunner(result=_sandbox(stdout=_witness_line(payload)))
    hist = tmp_path / "history.jsonl"
    rec = RunRecorder(cve_id="CVE-2019-10744", artifacts_dir=tmp_path / "cve",
                      history_path=hist)
    run_pbt_execute(_sig(), ProtoPollutionStrategy(), runner=runner, recorder=rec)

    rows = [json.loads(l) for l in hist.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(rows) == 1
    assert rows[0]["backend"] == "pbt"
    assert rows[0]["success"] is True
