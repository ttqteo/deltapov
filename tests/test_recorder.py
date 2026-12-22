"""Tests for RunRecorder — 3-layer observability.

Layer 1: per-step artefact files in a per-CVE directory (debug a single run).
Layer 2: structured console log (one line per step, human readable).
Layer 3: append-only JSONL run-log (aggregate analysis).
"""
from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from deltapov.observability.recorder import NullRecorder, RunRecorder


# Layer 1 — per-step artefacts


def test_record_step_writes_named_artifact(tmp_path):
    rec = RunRecorder(cve_id="CVE-X", artifacts_dir=tmp_path)
    rec.record_step("dte", payload={"sigma": ["a", "b"], "pi_count": 3})

    files = sorted(p.name for p in tmp_path.iterdir() if p.suffix == ".json")
    assert any("dte" in f for f in files)
    blob = json.loads((tmp_path / next(f for f in files if "dte" in f)).read_text())
    assert blob["sigma"] == ["a", "b"]


def test_steps_are_numbered_in_order(tmp_path):
    """Files should sort lexicographically into pipeline order so a directory
    listing reads top-to-bottom as the run progressed."""
    rec = RunRecorder(cve_id="CVE-X", artifacts_dir=tmp_path)
    for name in ("dte", "constraints", "z3_model", "template", "script", "sandbox", "verdict"):
        rec.record_step(name, payload={"step": name})

    artifact_names = sorted(p.name for p in tmp_path.iterdir())
    # All step files start with NN_ (zero-padded sequence)
    step_files = [n for n in artifact_names if n[:2].isdigit() and n[2] == "_"]
    assert len(step_files) == 7
    # Lexicographic sort matches insertion order
    indices = [int(n[:2]) for n in step_files]
    assert indices == sorted(indices)


def test_attempt_tag_embeds_a_prefix_in_filename(tmp_path):
    """Resample loop steps must be tagged ``a{N}_`` so a directory listing
    visually groups attempts (e.g. all attempt-2 files cluster together
    while still sorting in pipeline order).
    """
    rec = RunRecorder(cve_id="CVE-X", artifacts_dir=tmp_path)
    rec.record_step("llm_request", payload={}, attempt=2)
    rec.record_step("script", text="x;", suffix=".js", attempt=2)
    # Setup step (no attempt) — must NOT carry the tag.
    rec.record_step("constraints", text="t", suffix=".smt2")

    names = sorted(p.name for p in tmp_path.iterdir())
    assert any("_a2_llm_request" in n for n in names)
    assert any("_a2_script.js" in n for n in names)
    assert any("_constraints.smt2" in n for n in names)
    # No legacy ``a{N}_`` on the un-tagged setup step.
    assert not any(n.endswith("_a2_constraints.smt2") for n in names)


def test_attempt_tag_omitted_when_attempt_is_none(tmp_path):
    """Backwards compat: callers that don't pass ``attempt`` see the
    legacy ``NN_<name>.ext`` filename, no surprise tag."""
    rec = RunRecorder(cve_id="CVE-X", artifacts_dir=tmp_path)
    rec.record_step("dte", payload={})
    names = list(p.name for p in tmp_path.iterdir())
    assert any(n.endswith("_dte.json") for n in names)
    assert not any("_a" in n for n in names if "_a0" in n or "_aNone" in n)


def test_record_step_supports_raw_text(tmp_path):
    """SMT2 + JS source aren't JSON; recorder must accept raw text via `text=`."""
    rec = RunRecorder(cve_id="CVE-X", artifacts_dir=tmp_path)
    rec.record_step("constraints", text="(set-logic ALL)\n(assert true)\n", suffix=".smt2")

    smt_files = list(tmp_path.glob("*.smt2"))
    assert len(smt_files) == 1
    assert smt_files[0].read_text().startswith("(set-logic")


def test_record_step_persists_both_payload_and_text(tmp_path):
    """A step like 'llm' has structured metadata (model, latency) and a raw
    response body — both should land on disk."""
    rec = RunRecorder(cve_id="CVE-X", artifacts_dir=tmp_path)
    rec.record_step(
        "llm_response",
        payload={"model": "gpt-4o-mini", "latency_ms": 1180, "attempts": 1},
        text="```js\nconsole.log('x');\n```\n",
        suffix=".txt",
    )

    json_files = list(tmp_path.glob("*llm_response*.json"))
    txt_files = list(tmp_path.glob("*llm_response*.txt"))
    assert len(json_files) == 1
    assert len(txt_files) == 1
    assert json.loads(json_files[0].read_text())["model"] == "gpt-4o-mini"


# Layer 2 — console / structured logging


def test_record_step_emits_log_line(tmp_path, caplog):
    rec = RunRecorder(cve_id="CVE-X", artifacts_dir=tmp_path)
    with caplog.at_level(logging.INFO, logger="deltapov.observability"):
        rec.record_step("dte", payload={"sigma_count": 2, "pi_count": 3})

    assert any(
        "CVE-X" in r.message and "dte" in r.message for r in caplog.records
    ), f"missing log line; got {[r.message for r in caplog.records]}"


def test_log_line_includes_key_metrics(tmp_path, caplog):
    rec = RunRecorder(cve_id="CVE-Y", artifacts_dir=tmp_path)
    with caplog.at_level(logging.INFO, logger="deltapov.observability"):
        rec.record_step("llm", payload={"model": "gpt-4o-mini", "latency_ms": 850})

    msg = " ".join(r.message for r in caplog.records)
    assert "gpt-4o-mini" in msg
    assert "850" in msg


# Layer 3 — JSONL aggregate log


def test_jsonl_run_log_appends_one_line_per_step(tmp_path):
    jsonl_path = tmp_path / "run.jsonl"
    rec = RunRecorder(
        cve_id="CVE-Z", artifacts_dir=tmp_path, jsonl_path=jsonl_path,
    )
    rec.record_step("dte", payload={"sigma_count": 1})
    rec.record_step("verdict", payload={"success": False})

    lines = jsonl_path.read_text().strip().splitlines()
    assert len(lines) == 2
    rows = [json.loads(line) for line in lines]
    assert all(r["cve"] == "CVE-Z" for r in rows)
    assert {r["step"] for r in rows} == {"dte", "verdict"}
    assert all("ts" in r for r in rows)  # timestamp


def test_jsonl_appends_across_recorders(tmp_path):
    """Two CVEs writing to the same jsonl get interleaved correctly (as in a
    batch run)."""
    jsonl_path = tmp_path / "run.jsonl"
    for cve in ("CVE-A", "CVE-B"):
        rec = RunRecorder(cve_id=cve, artifacts_dir=tmp_path / cve, jsonl_path=jsonl_path)
        rec.record_step("dte", payload={})
        rec.record_step("verdict", payload={"success": True})

    rows = [json.loads(line) for line in jsonl_path.read_text().splitlines()]
    assert len(rows) == 4
    assert {r["cve"] for r in rows} == {"CVE-A", "CVE-B"}


def test_finalise_writes_summary_json(tmp_path):
    """finalise() drops one small per-CVE summary.json — the ONLY committable
    artefact from a run. NN_*.json step files are gitignored."""
    rec = RunRecorder(cve_id="CVE-X", artifacts_dir=tmp_path)
    rec.record_step("advisory", payload={"cve_id": "CVE-X", "package": "lodash",
                                          "vuln_type": "prototype_pollution"})
    rec.record_step("dte", payload={"cwe": "CWE-1321", "sigma_count": 2,
                                     "pi_count": 1, "delta_count": 3})
    rec.record_step("strategy", payload={"name": "ProtoPollutionStrategy", "cwe": "CWE-1321"})
    rec.record_step("z3", payload={"sat": True, "model": {"key": "__proto__"}, "model_size": 1})
    rec.record_step("llm_response", payload={
        "model": "gpt-4o-mini", "attempts": 1, "latency_ms": 850,
        "usage": {"prompt_tokens": 300, "completion_tokens": 150,
                  "total_tokens": 450, "cost": 0.0015},
    })
    rec.record_step("sandbox_request", payload={"image": "deltapov-sandbox:lodash-4.17.20"})
    rec.record_step("sandbox_result", payload={
        "exit_code": 0, "duration_s": 1.23, "timed_out": False,
    })
    rec.record_step("verdict", payload={
        "success": True, "failure_class": None,
        "reason": "strategy oracle matched success marker",
    })

    path = rec.finalise()
    assert path == tmp_path / "summary.json"
    blob = json.loads(path.read_text())
    # Identifiers
    assert blob["cve_id"] == "CVE-X"
    assert blob["package"] == "lodash"
    assert blob["cwe"] == "CWE-1321"
    # Pipeline-shape fields
    assert blob["sigma_count"] == 2
    assert blob["strategy"] == "ProtoPollutionStrategy"
    assert blob["z3_sat"] is True
    # LLM cost roll-up
    assert blob["llm_model"] == "gpt-4o-mini"
    assert blob["llm_prompt_tokens"] == 300
    assert blob["llm_completion_tokens"] == 150
    assert blob["llm_total_tokens"] == 450
    assert blob["llm_cost"] == 0.0015
    assert blob["llm_latency_ms"] == 850
    # Sandbox + verdict
    assert blob["sandbox_image"] == "deltapov-sandbox:lodash-4.17.20"
    assert blob["sandbox_exit_code"] == 0
    assert blob["success"] is True


def test_finalise_captures_level_2_enrichment_fields(tmp_path):
    """Summary/history rows must carry enough evidence to see why a run
    passed or failed, without unzipping the per-batch archive:

    - z3_model (did Z3 produce a non-trivial model?)
    - delta_preview (is Δ populated, or empty?)
    - sandbox stdout/stderr tail (what did the marker oracle see?)
    - pov_code (full reproducibility — last-attempt script.js inlined)
    """
    rec = RunRecorder(cve_id="CVE-X", artifacts_dir=tmp_path)
    rec.record_step("dte", payload={
        "cwe": "CWE-78", "sigma_count": 7, "pi_count": 0, "delta_count": 2,
        "signature": {"delta": ["pid = parseInt(pid, 10)",
                                "if(!isValidHostName(hostname))",
                                "guard 3 truncated " + "x" * 200]},
    })
    rec.record_step("z3", payload={"sat": True, "model": {"payload": "; "}})
    rec.record_step("script", text="const target = require('pkg');\n" * 5)
    rec.record_step("sandbox_result", payload={
        "exit_code": 0, "duration_s": 1.2, "timed_out": False,
        "stdout_bytes": 50, "stderr_bytes": 0,
        "stdout_tail": "DELTAPOV_TRIGGERED\nroot:x:0:0:root:/root:/bin/sh",
        "stderr_tail": "",
    })

    rec.finalise()
    blob = json.loads((tmp_path / "summary.json").read_text())

    assert blob["z3_model"] == {"payload": "; "}
    assert blob["delta_preview"][0] == "pid = parseInt(pid, 10)"
    assert blob["delta_preview"][1] == "if(!isValidHostName(hostname))"
    assert len(blob["delta_preview"]) == 3
    assert blob["delta_preview"][2].endswith("…")  # third item was truncated
    assert "DELTAPOV_TRIGGERED" in blob["sandbox_stdout_tail"]
    assert blob["sandbox_stderr_tail"] == ""
    assert blob["pov_code"].startswith("const target = require('pkg');")


def test_finalise_omits_level_2_fields_when_steps_didnt_fire(tmp_path):
    """If a pipeline crashed before producing Δ / Z3 / script, the corresponding
    enrichment fields must be absent (not None / not {}). A missing field is meaningful:
    a row missing pov_code means the run actually didn't get that far."""
    rec = RunRecorder(cve_id="CVE-X", artifacts_dir=tmp_path)
    rec.record_step("advisory", payload={"cve_id": "CVE-X"})
    rec.finalise()
    blob = json.loads((tmp_path / "summary.json").read_text())
    for absent in ("z3_model", "delta_preview", "pov_code",
                   "sandbox_stdout_tail", "sandbox_stderr_tail"):
        assert absent not in blob


def test_finalise_stamps_run_ts(tmp_path):
    """Every finalised summary carries a run_ts so the HTML report and
    the analysis can order historical runs and group by model."""
    rec = RunRecorder(cve_id="CVE-X", artifacts_dir=tmp_path)
    rec.record_step("verdict", payload={"success": False})
    rec.finalise()
    blob = json.loads((tmp_path / "summary.json").read_text())
    assert "run_ts" in blob
    # ISO 8601 with Z suffix (UTC) — sortable lexicographically
    assert blob["run_ts"].endswith("Z")
    assert "T" in blob["run_ts"]


def test_finalise_appends_to_history_jsonl(tmp_path):
    """history.jsonl is append-only — each finalise call grows it by one
    row regardless of which CVE wrote, so the same file accumulates a full
    cross-CVE × cross-model log."""
    history = tmp_path / "history.jsonl"

    for cve, model in [("CVE-A", "gpt-4o-mini"), ("CVE-B", "llama-3.3-70b"),
                       ("CVE-A", "claude-haiku-4.5")]:
        rec = RunRecorder(
            cve_id=cve, artifacts_dir=tmp_path / cve,
            history_path=history,
        )
        rec.record_step("llm_response", payload={"model": model})
        rec.record_step("verdict", payload={"success": False})
        rec.finalise()

    rows = [json.loads(line) for line in history.read_text().splitlines()]
    assert len(rows) == 3  # NOT overwritten
    assert [r["cve_id"] for r in rows] == ["CVE-A", "CVE-B", "CVE-A"]
    assert [r["llm_model"] for r in rows] == ["gpt-4o-mini", "llama-3.3-70b", "claude-haiku-4.5"]
    assert all("run_ts" in r for r in rows)


def test_finalise_history_disabled_when_path_none(tmp_path):
    rec = RunRecorder(cve_id="CVE-X", artifacts_dir=tmp_path, history_path=None)
    rec.record_step("verdict", payload={"success": True})
    rec.finalise()
    assert not list(tmp_path.glob("history.jsonl"))
    assert not list(tmp_path.parent.glob("history.jsonl"))


def test_finalise_emits_summary_even_when_pipeline_crashed_early(tmp_path):
    """If only advisory + dte steps fired (orchestrator raised mid-pipeline),
    summary.json still appears with whatever fields landed — batch
    relies on EVERY CVE producing a row."""
    rec = RunRecorder(cve_id="CVE-Y", artifacts_dir=tmp_path)
    rec.record_step("advisory", payload={"cve_id": "CVE-Y", "package": "x"})
    rec.record_step("dte", payload={"cwe": "CWE-1321"})
    path = rec.finalise()
    blob = json.loads(path.read_text())
    assert blob["cve_id"] == "CVE-Y"
    assert blob["package"] == "x"
    assert blob["cwe"] == "CWE-1321"
    # No verdict step yet — that field simply absent, not exception
    assert "success" not in blob


def test_text_log_writes_human_readable_lines(tmp_path):
    """text_log_path should produce a tail-friendly plain-text log alongside
    the JSONL data feed — same content, format optimised for `tail -f`."""
    log_path = tmp_path / "run.log"
    rec = RunRecorder(
        cve_id="CVE-X", artifacts_dir=tmp_path, text_log_path=log_path,
    )
    rec.record_step("dte", payload={"sigma_count": 2, "pi_count": 3})
    rec.record_step("verdict", payload={"success": False, "failure_class": "synthesis_no_trigger"})

    text = log_path.read_text(encoding="utf-8")
    lines = text.strip().splitlines()
    assert len(lines) == 2
    # Each line: [TIMESTAMP] CVE-id step summary
    assert "CVE-X" in lines[0]
    assert "dte" in lines[0]
    assert "sigma_count=2" in lines[0]
    assert "verdict" in lines[1]
    assert "success=False" in lines[1]
    # ISO-ish timestamp prefix
    assert lines[0].startswith("[")


def test_text_log_disabled_when_path_none(tmp_path):
    rec = RunRecorder(cve_id="CVE-X", artifacts_dir=tmp_path, text_log_path=None)
    rec.record_step("dte", payload={})
    assert not list(tmp_path.glob("*.log"))


def test_jsonl_disabled_when_path_none(tmp_path):
    rec = RunRecorder(cve_id="CVE-X", artifacts_dir=tmp_path, jsonl_path=None)
    rec.record_step("dte", payload={})
    # Sanity: no stray .jsonl file appears under the artifacts dir
    assert not list(tmp_path.glob("*.jsonl"))


# NullRecorder for callers that don't want observability


def test_null_recorder_is_silent(tmp_path):
    """orchestrator.run_one with no recorder should not crash — NullRecorder
    accepts any record_step call and writes nothing."""
    rec = NullRecorder()
    rec.record_step("dte", payload={"x": 1}, text="(set-logic ALL)", suffix=".smt2")
    # No exception, no files anywhere — by construction NullRecorder is a stub.


# Secrets redaction (LLM headers)


def test_record_step_redacts_authorization_header(tmp_path):
    rec = RunRecorder(cve_id="CVE-X", artifacts_dir=tmp_path)
    rec.record_step(
        "llm_request",
        payload={
            "headers": {"Authorization": "Bearer sk-or-v1-DEADBEEF", "Content-Type": "application/json"},
            "model": "x",
        },
    )
    blob = json.loads(next(tmp_path.glob("*llm_request*.json")).read_text())
    assert blob["headers"]["Authorization"] == "***REDACTED***"
    assert blob["headers"]["Content-Type"] == "application/json"
