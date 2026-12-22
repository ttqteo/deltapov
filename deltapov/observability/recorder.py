"""3-layer pipeline observability.

When the orchestrator runs one CVE, the recorder captures three orthogonal
views of what happened:

1. **Per-step artefacts** — JSON / raw-text files in a per-CVE directory.
   Names are zero-padded so a directory listing reads top-to-bottom in
   pipeline order (``01_dte.json``, ``02_constraints.smt2``, ...).
2. **Console log** — one structured INFO line per step, prefixed with
   ``[CVE-id]``. Lets you watch a run live or tail a batch.
3. **JSONL run-log** — append-only ``run.jsonl``. One row per step across
   all CVEs in a batch; used for result analysis (success rate per
   CWE, latency P95, LLM cost roll-up).

Inject a recorder into ``orchestrator.run_one`` (or pass ``NullRecorder``
to opt out). The recorder only records — it never decides anything about
pipeline behaviour, so wiring it on/off is risk-free.

Secrets policy: any payload key named ``Authorization`` or matching
``*api*key*`` (case-insensitive) is replaced with ``***REDACTED***`` before
being persisted. Prevents committing OpenRouter keys via per-CVE artefacts.
"""
from __future__ import annotations

import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional


log = logging.getLogger("deltapov.observability")


# Match secret-like keys but not "*_token*s*" composites (e.g. prompt_tokens).
# Pattern: full key must equal one of these words, OR end with "_key", OR contain "secret"/"password".
_SECRET_KEY_RE = re.compile(
    r"^(api[_-]?key|access[_-]?token|auth[_-]?token|bearer|secret|password|api[_-]?secret)$"
    r"|secret|password|[_-]key$",
    re.IGNORECASE,
)


def derive_batch_label(history_path: Optional[Path], batch_id: Optional[str]) -> Optional[str]:
    """Derive a stable ``batch-NNN`` label from sorted timestamps in history.jsonl.

    Groups existing rows by ``batch_id``, sorts batches by earliest ``run_ts``
    seen for each, and returns the 1-based index of ``batch_id`` formatted as
    ``batch-NNN``. If ``batch_id`` does not yet appear in history (first row
    of a new batch), anchors it at the current time so it lands at the end of
    the order.

    Returns ``None`` when ``batch_id`` is falsy. Legacy rows without a
    ``batch_id`` are skipped (their label stays ``None``).
    """
    if not batch_id:
        return None
    first_ts: dict[str, str] = {}
    if history_path is not None and Path(history_path).exists():
        with Path(history_path).open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                bid = row.get("batch_id")
                if not bid:
                    continue
                ts = row.get("run_ts") or ""
                if bid not in first_ts or ts < first_ts[bid]:
                    first_ts[bid] = ts
    if batch_id not in first_ts:
        first_ts[batch_id] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    sorted_batches = sorted(first_ts.items(), key=lambda kv: kv[1])
    for idx, (bid, _ts) in enumerate(sorted_batches, start=1):
        if bid == batch_id:
            return f"batch-{idx:03d}"
    return None


def _redact(value: Any) -> Any:
    """Walk a JSON-shaped structure and mask values whose key smells secret."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if k == "Authorization" or _SECRET_KEY_RE.search(str(k)):
                out[k] = "***REDACTED***"
            else:
                out[k] = _redact(v)
        return out
    if isinstance(value, list):
        return [_redact(v) for v in value]
    return value


# Public API


@dataclass
class RunRecorder:
    """Per-CVE observability sink. Construct one per orchestrator run."""

    cve_id: str
    artifacts_dir: Path
    jsonl_path: Optional[Path] = None
    text_log_path: Optional[Path] = None
    history_path: Optional[Path] = None
    _step_index: int = field(default=0, init=False)
    _summary: dict = field(default_factory=dict, init=False)

    def __post_init__(self) -> None:
        self.artifacts_dir = Path(self.artifacts_dir)
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        # Prune stale numbered step artifacts from a previous run. Step files
        # are ``NN_<name>...``; if a later run has fewer/renumbered steps, an
        # old file (e.g. ``08_z3.json``) lingers next to the new one and reads
        # as misleading evidence. Only ``NN_*`` traces are removed; durable
        # outputs (summary.json, verdict.json, _src/, _cpg/) are overwritten.
        for old in self.artifacts_dir.glob("[0-9][0-9]*_*"):
            if old.is_file():
                old.unlink()
        if self.jsonl_path is not None:
            self.jsonl_path = Path(self.jsonl_path)
            self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        if self.text_log_path is not None:
            self.text_log_path = Path(self.text_log_path)
            self.text_log_path.parent.mkdir(parents=True, exist_ok=True)
        if self.history_path is not None:
            self.history_path = Path(self.history_path)
            self.history_path.parent.mkdir(parents=True, exist_ok=True)

    def record_step(
        self,
        name: str,
        *,
        payload: Optional[dict] = None,
        text: Optional[str] = None,
        suffix: str = ".json",
        attempt: Optional[int] = None,
    ) -> None:
        """Persist + log + jsonl one pipeline step.

        - ``payload`` (dict): serialised as JSON to ``NN_<name>.json``
        - ``text`` (str): written as raw text to ``NN_<name><suffix>``
          (use ``.smt2`` for constraints, ``.js`` for scripts, ``.txt`` for
          LLM responses, etc.). Both can be supplied for a single step.
        - ``name`` ends up in the console log line and the jsonl row.
        - ``attempt``: when set, filenames include an ``a{N}_`` tag between
          the step index and the name (e.g. ``14_a2_script.js``). The
          orchestrator's resample loop uses this so a directory listing
          groups attempts visually — sort order stays correct because the
          numeric step index still leads.
        """
        self._step_index += 1
        attempt_tag = f"a{attempt}_" if attempt else ""
        prefix = f"{self._step_index:02d}_{attempt_tag}{name}"

        # Layer 1: artefacts
        if payload is not None:
            safe_payload = _redact(payload)
            (self.artifacts_dir / f"{prefix}.json").write_text(
                json.dumps(safe_payload, indent=2, default=str), encoding="utf-8"
            )
        if text is not None:
            (self.artifacts_dir / f"{prefix}{suffix}").write_text(text, encoding="utf-8")

        # Layer 0: tally key fields into the running summary (committable).
        self._update_summary(name, payload, text=text)

        # Layer 2: console log + optional human-readable file log
        summary = self._summarise(name, payload)
        log.info("[%s] %s — %s", self.cve_id, name, summary)
        if self.text_log_path is not None:
            ts = time.strftime("%Y-%m-%d %H:%M:%S")
            line = f"[{ts}] {self.cve_id:<35} {name:<20} {summary}\n"
            with self.text_log_path.open("a", encoding="utf-8") as fh:
                fh.write(line)

        # Layer 3: JSONL append
        if self.jsonl_path is not None:
            row = {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "cve": self.cve_id,
                "step": name,
            }
            if payload is not None:
                # Flatten scalar payload keys into the jsonl row to keep each
                # line greppable. Also flatten ONE level into known nested
                # dicts (``usage`` for LLM token counts, ``cost_details``)
                # so cost analysis doesn't need to crack open the
                # per-CVE artefact files.
                redacted = _redact(payload)
                for k, v in redacted.items():
                    if isinstance(v, (str, int, float, bool)) or v is None:
                        row[k] = v
                    elif isinstance(v, dict) and k in ("usage", "cost_details"):
                        for kk, vv in v.items():
                            if isinstance(vv, (str, int, float, bool)):
                                row[f"{k}.{kk}"] = vv
            with self.jsonl_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(row, default=str) + "\n")

    def _update_summary(
        self,
        name: str,
        payload: Optional[dict],
        text: Optional[str] = None,
    ) -> None:
        """Pull a small set of fields from each step into the running summary.

        Two roles:

        - Stable scalars (cwe, success, llm_model, ...) so that ``summary.json``
          and ``history.jsonl`` rows are self-contained — readable without
          unzipping the per-batch archive.
        - Evidence fields: z3_model, delta_preview, sandbox stdout/stderr tail,
          pov_code. They let a reader see why a run passed or failed from one
          jsonl row, without the (gitignored) step files.
        """
        if not payload and text is None:
            return
        payload = payload or {}
        if name == "advisory":
            for k in ("cve_id", "package", "vuln_type"):
                if payload.get(k):
                    self._summary[k] = payload[k]
        elif name == "dte":
            for k in ("cwe", "sigma_count", "pi_count", "delta_count"):
                if k in payload:
                    self._summary[k] = payload[k]
            # Preview the first few Δ items so a reader can tell at a
            # glance whether Δ was populated (e.g. ``parseInt(pid, 10)``) or
            # empty — without having to inspect taint_signature.json.
            sig = payload.get("signature") or {}
            delta = sig.get("delta") or []
            if delta:
                preview = []
                for item in delta[:3]:
                    s = str(item).strip()
                    if len(s) > 120:
                        s = s[:120] + "…"
                    preview.append(s)
                self._summary["delta_preview"] = preview
        elif name == "dte_timing":
            # Surfaces Joern build + Δ-extraction wall clock so the
            # dashboard can flag scalability cliffs before they become
            # joern_timeout verdicts (large npm files: lodash 539 KB).
            for k in ("dte_duration_s", "timed_out", "joern_timeout_s"):
                if k in payload:
                    self._summary[f"dte_{k}" if not k.startswith("dte_") else k] = payload[k]
        elif name == "strategy":
            self._summary["strategy"] = payload.get("name")
        elif name == "z3":
            self._summary["z3_sat"] = payload.get("sat")
            # The actual model dict — typically ``{"path": "../"}`` or
            # ``{"payload": "; "}``. Shows whether Z3 contributed anything
            # beyond a trivial value.
            model = payload.get("model")
            if model is not None:
                self._summary["z3_model"] = model
        elif name == "script":
            # Persist the final assembled PoV (typically 1-3 KB) so
            # ``history.jsonl`` is reproducible on another machine — no need
            # to unzip ``results/archive/pilot_<batch>.zip``. Resample loop
            # writes this once per attempt; last write wins which matches the
            # verdict / sandbox_result fields' semantics.
            if text is not None:
                self._summary["pov_code"] = text
        elif name == "llm_response":
            self._summary["llm_model"] = payload.get("model")
            self._summary["llm_attempts"] = payload.get("attempts")
            self._summary["llm_latency_ms"] = payload.get("latency_ms")
            usage = payload.get("usage") or {}
            for k in ("prompt_tokens", "completion_tokens", "total_tokens", "cost"):
                if k in usage:
                    self._summary[f"llm_{k}"] = usage[k]
        elif name == "llm_failed":
            self._summary["llm_error"] = payload.get("error", "")[:200]
        elif name == "sandbox_request":
            self._summary["sandbox_image"] = payload.get("image")
        elif name == "sandbox_result":
            for k in ("exit_code", "duration_s", "timed_out"):
                if k in payload:
                    self._summary[f"sandbox_{k}"] = payload[k]
            # Tail the actual stdout/stderr content (orchestrator
            # passes already-truncated strings). Last attempt wins, which is
            # what we want — the verdict reflects the last attempt too.
            if "stdout_tail" in payload:
                self._summary["sandbox_stdout_tail"] = payload["stdout_tail"]
            if "stderr_tail" in payload:
                self._summary["sandbox_stderr_tail"] = payload["stderr_tail"]
        elif name == "pbt_witness":
            # PBT EXECUTE evidence: numRuns / numShrinks / seed = the
            # determinism + efficiency signal behind the reported success
            # (reproducible from spec+seed, no LLM variance).
            for src, dst in (("found", "pbt_found"), ("seed", "pbt_seed"),
                             ("numShrinks", "pbt_shrinks"), ("numRuns", "pbt_runs")):
                if src in payload:
                    self._summary[dst] = payload[src]
            w = payload.get("witness")
            if isinstance(w, dict) and "key" in w:
                self._summary["pbt_witness_key"] = w["key"]
        elif name == "verdict":
            # ``backend`` (z3_llm | pbt) + ``reason_code`` + ``reflect_rounds``
            # are set by the PBT backend only, so rows from both backends
            # share one history.jsonl and can be filtered by ``backend``.
            for k in ("success", "failure_class", "reason",
                      "backend", "reason_code", "reflect_rounds"):
                if k in payload:
                    self._summary[k] = payload[k]

    def finalise(self) -> Path:
        """Write summary.json for this CVE and append to history.jsonl.

        summary.json is the LATEST run only — small (~500 B), useful for the
        HTML report's "current state" view.

        history.jsonl (when ``history_path`` is set) accumulates one row per
        run, each tagged with ``run_ts`` (UTC ISO 8601) so the same CVE
        re-run with a different model / strategy produces a new row
        instead of overwriting, which allows cross-model comparison.
        """
        # cve_id is the canonical first field even if the advisory step
        # didn't fire (e.g. orchestrator crashed before advisory was loaded).
        self._summary.setdefault("cve_id", self.cve_id)
        # Stamp every finalised run so history rows can be ordered + grouped.
        self._summary["run_ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        # Set ``DELTAPOV_BATCH_ID`` once at the start of
        # a batch so every CVE finalised inside that batch lands with the
        # same id. Standalone runs (no env) leave the field absent — the
        # HTML report's post-hoc clusterer groups orphans by run_ts gap.
        batch_id = os.environ.get("DELTAPOV_BATCH_ID")
        if batch_id:
            self._summary["batch_id"] = batch_id
            label = derive_batch_label(self.history_path, batch_id)
            if label:
                self._summary["batch_label"] = label

        path = self.artifacts_dir / "summary.json"
        path.write_text(
            json.dumps(self._summary, indent=2, default=str),
            encoding="utf-8",
        )

        if self.history_path is not None:
            with self.history_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(self._summary, default=str) + "\n")

        return path

    @property
    def summary(self) -> dict:
        """Read-only view of the accumulated per-step fields."""
        return dict(self._summary)

    @staticmethod
    def _summarise(name: str, payload: Optional[dict]) -> str:
        if not payload:
            return "ok"
        # Prefer a few canonical short fields if present, else first scalar pair.
        priority = ("model", "latency_ms", "duration_s", "exit_code", "success",
                    "sat", "sigma_count", "pi_count", "delta_count", "attempts",
                    "failure_class", "image")
        bits = []
        for k in priority:
            if k in payload:
                bits.append(f"{k}={payload[k]}")
        if not bits:
            for k, v in payload.items():
                if isinstance(v, (str, int, float, bool)):
                    bits.append(f"{k}={v}")
                    break
        return ", ".join(bits) or "ok"


class NullRecorder:
    """Drop-in no-op recorder for callers that don't want observability.

    Tests + production both use the same ``recorder.record_step(...)`` call
    site; supply a NullRecorder to disable everything without conditional
    branches in the orchestrator.
    """

    def record_step(
        self,
        name: str,
        *,
        payload: Optional[dict] = None,
        text: Optional[str] = None,
        suffix: str = ".json",
        attempt: Optional[int] = None,
    ) -> None:
        return None

    def finalise(self) -> None:
        return None

    @property
    def summary(self) -> dict:
        return {}


__all__ = ["RunRecorder", "NullRecorder", "derive_batch_label"]
