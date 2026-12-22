"""End-to-end orchestrator — DTE → synthesis → sandbox → verdict.

The orchestrator is the seam between the four sub-modules. We test it with all
external boundaries mocked (Joern, OpenRouter, Docker) and verify the data
flow + the order of calls. A real pilot run is exercised by the CLI script
``deltapov.scripts.pilot`` and lives outside the unit-test suite.
"""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from deltapov.dte.taint_signature import TaintSignature
from deltapov.orchestrator import OrchestratorError, run_one, run_one_dispatch
from deltapov.validator.docker_runner import SandboxResult


# Fixtures


def _write_dataset(tmp_path: Path, *, with_post: bool = True) -> Path:
    """Lay out a CVE folder mimicking dataset/npm/CVE-XXXX/."""
    cve_dir = tmp_path / "CVE-TEST-0001"
    cve_dir.mkdir()
    (cve_dir / "vulnerable.js").write_text(
        "function safeGet(object, key) { return object[key]; }\n",
        encoding="utf-8",
    )
    (cve_dir / "patch.diff").write_text(
        "diff --git a/vulnerable.js b/vulnerable.js\n"
        "--- a/vulnerable.js\n+++ b/vulnerable.js\n"
        "@@ -1 +1,4 @@\n"
        " function safeGet(object, key) {\n"
        "+  if (key === '__proto__') return;\n"
        "+  if (key === 'constructor') return;\n"
        "   return object[key];\n }\n",
        encoding="utf-8",
    )
    advisory = {
        "cve_id": "CVE-TEST-0001",
        "package": "lodash",
        "vuln_type": "prototype_pollution",
    }
    (cve_dir / "advisory.json").write_text(json.dumps(advisory), encoding="utf-8")
    return cve_dir


def _fake_signature():
    return TaintSignature(
        cve_id="CVE-TEST-0001",
        cwe="CWE-1321",
        package="lodash",
        sigma=["object", "key"],
        pi=[("safeGet", "object[key]")],
        delta=["if (key === '__proto__') return;"],
        not_san=["if (key === '__proto__') return;"],
    )


# Happy path


def test_run_one_pipeline_success(tmp_path):
    cve_dir = _write_dataset(tmp_path)
    sig = _fake_signature()

    fake_runner = MagicMock()
    fake_runner.run.return_value = SandboxResult(
        stdout="DELTAPOV_TRIGGERED\n", stderr="",
        exit_code=0, duration_s=0.5, timed_out=False,
    )

    with patch("deltapov.orchestrator.extract_signature", return_value=sig) as m_extract, \
         patch("deltapov.orchestrator.JoernCLI"):
        verdict = run_one(
            cve_dir,
            sandbox_runner=fake_runner,
            llm_concretizer=None,  # use deterministic template fallback
        )

    m_extract.assert_called_once()
    fake_runner.run.assert_called_once()
    assert verdict.success is True
    assert verdict.cve_id == "CVE-TEST-0001"
    assert verdict.cwe == "CWE-1321"


def test_run_one_uses_llm_concretizer_when_provided(tmp_path):
    cve_dir = _write_dataset(tmp_path)
    sig = _fake_signature()

    fake_llm = MagicMock()
    fake_llm.concretize.return_value = MagicMock(
        pov_code="console.log('DELTAPOV_TRIGGERED');",
        raw_response="...",
        model="m",
        attempts=1,
    )
    fake_runner = MagicMock()
    fake_runner.run.return_value = SandboxResult(
        stdout="DELTAPOV_TRIGGERED\n", stderr="",
        exit_code=0, duration_s=0.3, timed_out=False,
    )

    with patch("deltapov.orchestrator.extract_signature", return_value=sig), \
         patch("deltapov.orchestrator.JoernCLI"):
        verdict = run_one(
            cve_dir,
            sandbox_runner=fake_runner,
            llm_concretizer=fake_llm,
        )

    fake_llm.concretize.assert_called_once()
    # The script handed to the runner is the LLM output, not the template
    runner_kwargs = fake_runner.run.call_args
    script_arg = runner_kwargs.args[0] if runner_kwargs.args else runner_kwargs.kwargs["script"]
    assert "DELTAPOV_TRIGGERED" in script_arg
    assert verdict.success is True


def test_run_one_unsat_falls_back_to_empty_model(tmp_path):
    """If Z3 returns unsat, the orchestrator still proceeds with an empty model
    so the strategy template can attempt a default payload — we want a verdict
    either way, not an exception."""
    cve_dir = _write_dataset(tmp_path)
    sig = _fake_signature()
    fake_runner = MagicMock()
    fake_runner.run.return_value = SandboxResult(
        stdout="fail\n", stderr="", exit_code=0, duration_s=0.1, timed_out=False,
    )

    from deltapov.synthesis.z3_solver import SolveResult

    with patch("deltapov.orchestrator.extract_signature", return_value=sig), \
         patch("deltapov.orchestrator.JoernCLI"), \
         patch("deltapov.orchestrator.solve_smt2", return_value=SolveResult(sat=False)):
        verdict = run_one(cve_dir, sandbox_runner=fake_runner)

    assert verdict.success is False
    assert verdict.cve_id == "CVE-TEST-0001"


def test_run_one_unknown_cwe_raises(tmp_path):
    cve_dir = _write_dataset(tmp_path)
    sig = TaintSignature(
        cve_id="CVE-TEST-0001",
        cwe="CWE-9999",  # not in registry
        package="lodash",
    )

    with patch("deltapov.orchestrator.extract_signature", return_value=sig), \
         patch("deltapov.orchestrator.JoernCLI"):
        with pytest.raises(OrchestratorError) as exc:
            run_one(cve_dir, sandbox_runner=MagicMock())

    assert "no strategy" in str(exc.value).lower()


def test_run_one_persists_artifacts(tmp_path):
    cve_dir = _write_dataset(tmp_path)
    sig = _fake_signature()
    fake_runner = MagicMock()
    fake_runner.run.return_value = SandboxResult(
        stdout="DELTAPOV_TRIGGERED\n", stderr="", exit_code=0, duration_s=0.2, timed_out=False,
    )
    artifacts = tmp_path / "out"

    with patch("deltapov.orchestrator.extract_signature", return_value=sig), \
         patch("deltapov.orchestrator.JoernCLI"):
        run_one(cve_dir, sandbox_runner=fake_runner, artifacts_dir=artifacts)

    assert (artifacts / "taint_signature.json").exists()
    assert (artifacts / "constraints.smt2").exists()
    assert (artifacts / "script.js").exists()
    assert (artifacts / "verdict.json").exists()
    blob = json.loads((artifacts / "verdict.json").read_text())
    assert blob["success"] is True


# Best-of-N resample loop


def test_run_one_resamples_on_no_trigger_until_success(tmp_path):
    """``llm_n_samples=3`` must resample on synthesis_no_trigger; the loop
    exits as soon as one attempt's sandbox hits the oracle marker."""
    cve_dir = _write_dataset(tmp_path)
    sig = _fake_signature()

    fake_llm = MagicMock()
    fake_llm.concretize.side_effect = [
        MagicMock(pov_code="console.log('NOPE_1');", raw_response="", model="m", attempts=1),
        MagicMock(pov_code="console.log('NOPE_2');", raw_response="", model="m", attempts=1),
        MagicMock(pov_code="console.log('DELTAPOV_TRIGGERED');", raw_response="",
                  model="m", attempts=1),
    ]
    fake_runner = MagicMock()
    fake_runner.run.side_effect = [
        SandboxResult(stdout="NOPE_1\n", stderr="", exit_code=0,
                      duration_s=0.1, timed_out=False),
        SandboxResult(stdout="NOPE_2\n", stderr="", exit_code=0,
                      duration_s=0.1, timed_out=False),
        SandboxResult(stdout="DELTAPOV_TRIGGERED\n", stderr="", exit_code=0,
                      duration_s=0.1, timed_out=False),
    ]

    with patch("deltapov.orchestrator.extract_signature", return_value=sig), \
         patch("deltapov.orchestrator.JoernCLI"):
        verdict = run_one(
            cve_dir,
            sandbox_runner=fake_runner,
            llm_concretizer=fake_llm,
            llm_n_samples=3,
        )

    assert verdict.success is True
    assert fake_llm.concretize.call_count == 3
    assert fake_runner.run.call_count == 3
    # Per-call temperature override must rise across attempts (deterministic
    # first, then explore). Check the kwargs of each call.
    temps = [c.kwargs.get("temperature") for c in fake_llm.concretize.call_args_list]
    assert temps[0] == 0.0
    assert all(t is not None and t >= temps[i - 1] for i, t in enumerate(temps[1:], 1))


def test_run_one_resample_stops_on_non_synthesis_failure(tmp_path):
    """Timeouts / missing modules must NOT trigger resample — those are not
    LLM problems and resampling would just waste API calls."""
    cve_dir = _write_dataset(tmp_path)
    sig = _fake_signature()

    fake_llm = MagicMock()
    fake_llm.concretize.return_value = MagicMock(
        pov_code="require('missing');", raw_response="", model="m", attempts=1,
    )
    fake_runner = MagicMock()
    # exit_code 1 + stderr mentioning MODULE_NOT_FOUND yields
    # ``validation_module_missing`` (not synthesis_no_trigger).
    fake_runner.run.return_value = SandboxResult(
        stdout="", stderr="Error: Cannot find module 'missing'\nMODULE_NOT_FOUND",
        exit_code=1, duration_s=0.1, timed_out=False,
    )

    with patch("deltapov.orchestrator.extract_signature", return_value=sig), \
         patch("deltapov.orchestrator.JoernCLI"):
        verdict = run_one(
            cve_dir,
            sandbox_runner=fake_runner,
            llm_concretizer=fake_llm,
            llm_n_samples=5,  # try hard — but loop should still exit at 1
        )

    assert verdict.success is False
    # Validator-level failure → loop must NOT resample.
    assert fake_llm.concretize.call_count == 1
    assert fake_runner.run.call_count == 1


def test_run_one_resamples_on_runtime_error_too(tmp_path):
    """Runtime errors (TypeError / ReferenceError from incomplete mocks or
    wrong arg types) MUST trigger refinement — the model can see the stderr
    trace and patch its mock / args next attempt. Differs from
    ``validation_module_missing`` which is unfixable by refinement and
    short-circuits."""
    cve_dir = _write_dataset(tmp_path)
    sig = _fake_signature()

    fake_llm = MagicMock()
    fake_llm.concretize.side_effect = [
        MagicMock(pov_code="A();", raw_response="", model="m", attempts=1),
        MagicMock(pov_code="B();", raw_response="", model="m", attempts=1),
        MagicMock(pov_code="DELTAPOV_TRIGGERED;", raw_response="",
                  model="m", attempts=1),
    ]
    fake_runner = MagicMock()
    fake_runner.run.side_effect = [
        # Attempt 1: TypeError — runtime crash (NOT no_trigger). Must retry.
        SandboxResult(
            stdout="", stderr="TypeError: res.setHeader is not a function",
            exit_code=1, duration_s=0.1, timed_out=False,
        ),
        # Attempt 2: still bad — different crash. Must retry.
        SandboxResult(
            stdout="", stderr="TypeError: req.method is undefined",
            exit_code=1, duration_s=0.1, timed_out=False,
        ),
        # Attempt 3: marker emitted, oracle hits.
        SandboxResult(
            stdout="DELTAPOV_TRIGGERED\n", stderr="",
            exit_code=0, duration_s=0.1, timed_out=False,
        ),
    ]

    with patch("deltapov.orchestrator.extract_signature", return_value=sig), \
         patch("deltapov.orchestrator.JoernCLI"):
        verdict = run_one(
            cve_dir,
            sandbox_runner=fake_runner,
            llm_concretizer=fake_llm,
            llm_n_samples=3,
        )

    assert fake_llm.concretize.call_count == 3
    assert verdict.success is True

    # Attempt 2 prompt must carry attempt 1's stderr so the model can fix
    # the missing-method mock.
    prev2 = fake_llm.concretize.call_args_list[1].kwargs.get("previous_attempts")
    assert prev2 and "res.setHeader" in prev2[0]["sandbox_stderr"]
    assert prev2[0]["failure_class"] == "validation_runtime_error"


def test_run_one_passes_previous_attempts_to_each_resample(tmp_path):
    """Iterative refinement: attempt N+1 must receive the failed pov + sandbox
    witness from attempt N. Attempt 1 sees no prior context (empty list)."""
    cve_dir = _write_dataset(tmp_path)
    sig = _fake_signature()

    fake_llm = MagicMock()
    fake_llm.concretize.side_effect = [
        MagicMock(pov_code="A();", raw_response="", model="m", attempts=1),
        MagicMock(pov_code="B();", raw_response="", model="m", attempts=1),
        MagicMock(pov_code="C();", raw_response="", model="m", attempts=1),
    ]
    fake_runner = MagicMock()
    fake_runner.run.side_effect = [
        SandboxResult(stdout="dud A\n", stderr="warn A", exit_code=0,
                      duration_s=0.1, timed_out=False),
        SandboxResult(stdout="dud B\n", stderr="warn B", exit_code=0,
                      duration_s=0.1, timed_out=False),
        SandboxResult(stdout="dud C\n", stderr="warn C", exit_code=0,
                      duration_s=0.1, timed_out=False),
    ]

    with patch("deltapov.orchestrator.extract_signature", return_value=sig), \
         patch("deltapov.orchestrator.JoernCLI"):
        run_one(
            cve_dir,
            sandbox_runner=fake_runner,
            llm_concretizer=fake_llm,
            llm_n_samples=3,
        )

    calls = fake_llm.concretize.call_args_list
    assert len(calls) == 3

    # Attempt 1 — fresh start, no refinement context yet
    assert "previous_attempts" not in calls[0].kwargs

    # Attempt 2 — must carry attempt 1's witness
    prev2 = calls[1].kwargs.get("previous_attempts")
    assert prev2 and len(prev2) == 1
    assert prev2[0]["pov_code"] == "A();"
    assert "dud A" in prev2[0]["sandbox_stdout"]
    assert prev2[0]["sandbox_stderr"] == "warn A"
    assert prev2[0]["failure_class"] == "synthesis_no_trigger"

    # Attempt 3 — must carry both prior witnesses, in order
    prev3 = calls[2].kwargs.get("previous_attempts")
    assert prev3 and len(prev3) == 2
    assert [p["pov_code"] for p in prev3] == ["A();", "B();"]


def test_extract_patch_context_snippet_uses_patch_diff_not_oracle(tmp_path):
    """Method check: the helper must derive the snippet location purely
    from patch.diff (legitimate input) — never from oracle.json which is
    reserved for the validator's success criterion.

    Build a minimal pre-source tree + a unified diff that touches
    ``lib/serve.js`` lines 10-12. Verify the helper picks that file and
    returns a window around those lines, even when oracle.json is absent
    entirely.
    """
    from deltapov.orchestrator import _extract_patch_context_snippet

    pre = tmp_path / "pre"
    pre.mkdir()
    # Synthetic pre source. Line numbering matters for the slice assertion.
    (pre / "serve.js").write_text(
        "\n".join([
            "// line 1",
            "var fs = require('fs');",
            "// line 3",
            "// line 4",
            "// line 5",
            "// line 6",
            "// line 7",
            "// line 8",
            "// line 9",
            "exports.handleRequest = function(vpath, path, req, res) {",
            "  // unsafe",
            "  res.end(fs.readFileSync(path + req.url));",
            "};",
            "// line 14",
        ]),
        encoding="utf-8",
    )
    diff = (
        "diff --git a/lib/serve.js b/lib/serve.js\n"
        "--- a/lib/serve.js\n"
        "+++ b/lib/serve.js\n"
        "@@ -10,3 +10,4 @@\n"
        " exports.handleRequest = function(vpath, path, req, res) {\n"
        "-  res.end(fs.readFileSync(path + req.url));\n"
        "+  if (path.indexOf('..') !== -1) return;\n"
        "+  res.end(fs.readFileSync(path + req.url));\n"
        " };\n"
    )

    out = _extract_patch_context_snippet(pre, diff, context_lines=3)
    assert out is not None
    assert out["file"].endswith("serve.js")
    # source_start=10, source_length=3 → range "10-12"
    assert out["hunk_range"] == "10-12"
    # Window center ~line 10, ±3 → starts at line 7 (clamped at file top
    # when context exceeds file head). Snippet must include the real
    # function signature so the LLM sees what to call.
    assert "handleRequest" in out["snippet"]


def test_extract_patch_context_snippet_skips_test_and_metadata_files(tmp_path):
    """First JS hunk wins, but tests/, package.json, lockfiles must be
    skipped — those are not the vulnerable function under study."""
    from deltapov.orchestrator import _extract_patch_context_snippet

    pre = tmp_path / "pre"
    pre.mkdir()
    (pre / "real.js").write_text(
        "function vuln() {}\n" * 20, encoding="utf-8",
    )
    diff = (
        "diff --git a/package.json b/package.json\n"
        "--- a/package.json\n+++ b/package.json\n"
        "@@ -1 +1 @@\n-\"version\": \"1.0.0\"\n+\"version\": \"1.0.1\"\n"
        "diff --git a/test/spec.js b/test/spec.js\n"
        "--- a/test/spec.js\n+++ b/test/spec.js\n"
        "@@ -1 +1 @@\n-old\n+new\n"
        "diff --git a/real.js b/real.js\n"
        "--- a/real.js\n+++ b/real.js\n"
        "@@ -5,1 +5,2 @@\n function vuln() {}\n+function guard() {}\n"
    )
    out = _extract_patch_context_snippet(pre, diff, context_lines=2)
    assert out is not None
    assert out["file"].endswith("real.js")
    assert "vuln" in out["snippet"]


def test_extract_patch_context_snippet_returns_none_without_diff(tmp_path):
    """Empty/missing diff → ``None`` — caller falls back to no-snippet mode
    without raising."""
    from deltapov.orchestrator import _extract_patch_context_snippet
    pre = tmp_path / "pre"
    pre.mkdir()
    assert _extract_patch_context_snippet(pre, None) is None
    assert _extract_patch_context_snippet(pre, "") is None


def test_run_one_default_n_samples_is_one(tmp_path):
    """Behavioural compatibility: default ``llm_n_samples=1`` keeps the
    legacy single-shot pipeline for callers that don't opt in."""
    cve_dir = _write_dataset(tmp_path)
    sig = _fake_signature()

    fake_llm = MagicMock()
    fake_llm.concretize.return_value = MagicMock(
        pov_code="console.log('NOPE');", raw_response="", model="m", attempts=1,
    )
    fake_runner = MagicMock()
    fake_runner.run.return_value = SandboxResult(
        stdout="NOPE\n", stderr="", exit_code=0, duration_s=0.1, timed_out=False,
    )

    with patch("deltapov.orchestrator.extract_signature", return_value=sig), \
         patch("deltapov.orchestrator.JoernCLI"):
        verdict = run_one(
            cve_dir, sandbox_runner=fake_runner, llm_concretizer=fake_llm,
        )

    assert fake_llm.concretize.call_count == 1
    assert verdict.success is False  # no trigger, no resample = single fail


# IMPLEMENT-dispatch: signature picks the backend


def _structural_signature():
    """Π=∅ prototype-pollution signature — the structural class that auto-route
    sends to the PBT generator (ProtoPollutionStrategy.pbt_primary is True)."""
    return TaintSignature(
        cve_id="CVE-TEST-0001",
        cwe="CWE-1321",
        package="lodash",
        sigma=["object", "key"],
        pi=[],  # structural injection — no path condition to solve
        delta=["if (key === '__proto__') return;"],
        not_san=["if (key === '__proto__') return;"],
    )


def _pbt_ok():
    v = MagicMock(name="pbt_verdict")
    v.success = True
    v.extra = {"reason_code": "confirmed"}
    return v


def _pbt_no_witness():
    v = MagicMock(name="pbt_verdict")
    v.success = False
    v.failure_class = "synthesis_no_trigger"
    v.extra = {"reason_code": "no_witness_in_domain"}
    return v


def test_dispatch_auto_routes_structural_to_pbt(tmp_path):
    cve_dir = _write_dataset(tmp_path)
    sig = _structural_signature()
    pbt_verdict = _pbt_ok()
    fake_runner = MagicMock()  # must NOT be used to run a Z3 template

    with patch("deltapov.orchestrator.extract_signature", return_value=sig), \
         patch("deltapov.orchestrator.JoernCLI"), \
         patch("deltapov.orchestrator._pbt_execute_spec",
               return_value=pbt_verdict) as m_pbt, \
         patch("deltapov.orchestrator._pbt_finalise"):
        verdict = run_one_dispatch(cve_dir, sandbox_runner=fake_runner)

    m_pbt.assert_called_once()
    assert verdict is pbt_verdict
    fake_runner.run.assert_not_called()  # confirmed by PBT, Z3 path skipped


def test_dispatch_auto_pbt_no_witness_falls_back_to_z3(tmp_path):
    """auto + PBT finds no witness → fall through to Z3+LLM; the verdict is
    attributed to the z3_fallback backend, not miscredited to PBT."""
    cve_dir = _write_dataset(tmp_path)
    sig = _structural_signature()
    fake_runner = MagicMock()
    fake_runner.run.return_value = SandboxResult(
        stdout="DELTAPOV_TRIGGERED\n", stderr="", exit_code=0,
        duration_s=0.1, timed_out=False,
    )

    with patch("deltapov.orchestrator.extract_signature", return_value=sig), \
         patch("deltapov.orchestrator.JoernCLI"), \
         patch("deltapov.orchestrator._pbt_execute_spec",
               return_value=_pbt_no_witness()) as m_pbt, \
         patch("deltapov.orchestrator._pbt_finalise") as m_fin:
        verdict = run_one_dispatch(cve_dir, sandbox_runner=fake_runner,
                                   llm_concretizer=None)

    m_pbt.assert_called_once()
    m_fin.assert_not_called()          # PBT not finalised — Z3 owns the verdict
    fake_runner.run.assert_called_once()  # Z3 fallback actually ran
    assert verdict.success is True
    assert verdict.extra["dispatched_via"] == "pbt_then_z3"
    assert verdict.extra["backend"] == "z3_fallback"
    assert verdict.extra["pbt_reason_code"] == "no_witness_in_domain"


def test_dispatch_auto_structural_pbt_regardless_of_pi(tmp_path):
    """Routing is by CLASS, not Π: a pbt_primary (proto/path) sig auto-routes to the
    PBT generator even when Joern recovered a source->sink path (Π≠∅). Guards the fix
    that dropped the parser-bug-era ``len(sig.pi)==0`` gate, which had misrouted
    recovered structural cases to Z3 (the default fixture sig is CWE-1321 with Π≠∅)."""
    cve_dir = _write_dataset(tmp_path)
    sig = _fake_signature()  # CWE-1321 prototype pollution, pi non-empty (Π≠∅)
    fake_runner = MagicMock()
    fake_runner.run.return_value = SandboxResult(
        stdout="DELTAPOV_TRIGGERED\n", stderr="", exit_code=0,
        duration_s=0.1, timed_out=False,
    )

    with patch("deltapov.orchestrator.extract_signature", return_value=sig), \
         patch("deltapov.orchestrator.JoernCLI"), \
         patch("deltapov.orchestrator._pbt_execute_spec",
               return_value=_pbt_no_witness()) as m_pbt, \
         patch("deltapov.orchestrator._pbt_finalise"):
        run_one_dispatch(cve_dir, sandbox_runner=fake_runner, llm_concretizer=None)

    m_pbt.assert_called_once()   # structural -> PBT tried (was Z3-only under the stale Π gate)


def test_dispatch_default_backend_z3_does_not_route_even_when_structural(tmp_path):
    """run_one defaults to backend='z3' — back-compat: structural sigs still take
    the legacy path unless the caller opts into auto/pbt."""
    cve_dir = _write_dataset(tmp_path)
    sig = _structural_signature()
    fake_runner = MagicMock()
    fake_runner.run.return_value = SandboxResult(
        stdout="DELTAPOV_TRIGGERED\n", stderr="", exit_code=0,
        duration_s=0.1, timed_out=False,
    )

    with patch("deltapov.orchestrator.extract_signature", return_value=sig), \
         patch("deltapov.orchestrator.JoernCLI"), \
         patch("deltapov.orchestrator._pbt_execute_spec") as m_pbt:
        run_one(cve_dir, sandbox_runner=fake_runner, llm_concretizer=None)

    m_pbt.assert_not_called()  # default backend is z3
    fake_runner.run.assert_called_once()


def test_dispatch_backend_pbt_forces_pbt_no_fallback(tmp_path):
    """Ablation: backend='pbt' routes to PBT and does NOT fall back even on a
    non-confirm (pure-PBT measurement)."""
    cve_dir = _write_dataset(tmp_path)
    sig = _fake_signature()  # Π≠∅, would auto-route to Z3
    pbt_verdict = _pbt_no_witness()
    fake_runner = MagicMock()

    with patch("deltapov.orchestrator.extract_signature", return_value=sig), \
         patch("deltapov.orchestrator.JoernCLI"), \
         patch("deltapov.orchestrator._pbt_execute_spec",
               return_value=pbt_verdict) as m_pbt, \
         patch("deltapov.orchestrator._pbt_finalise"):
        verdict = run_one(cve_dir, sandbox_runner=fake_runner, backend="pbt")

    m_pbt.assert_called_once()
    assert verdict is pbt_verdict          # returned as-is, no Z3 fallback
    fake_runner.run.assert_not_called()


def test_dispatch_unknown_backend_raises(tmp_path):
    cve_dir = _write_dataset(tmp_path)
    sig = _fake_signature()
    with patch("deltapov.orchestrator.extract_signature", return_value=sig), \
         patch("deltapov.orchestrator.JoernCLI"):
        with pytest.raises(OrchestratorError):
            run_one(cve_dir, sandbox_runner=MagicMock(), backend="nope")
