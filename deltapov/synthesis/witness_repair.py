"""Feedback-driven repair loop for the command-injection arm of the ablation.

Each round the model reads the sandbox trace, whether the sink was reached, and
what it already tried on this case, then proposes the NEXT trigger sample. The
feedback loop is compared with a baseline that gets the same number of attempts
but no feedback, to measure what the feedback itself adds.

Diversity for the no-feedback baseline comes from a prompt nonce, never from
temperature, so that runs stay replayable.

Contents: the feedback primitives (parse_probe, build_repair_feedback), the LLM
adjuster (make_cmdinj_feedback_adjuster), the feedback loop (run_witness_repair, layer ``L_repair``),
and the blind-resample control (run_blind_resample, layer ``L_repair_blind``).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

_PROBE_MARKER = "DELTAPOV_PROBE"


def _load_cache(path: Path | None) -> list[str] | None:
    """Return cached proposal tokens, or None on miss / unreadable cache. Mirror of
    llm_reflect._load_cache so a re-run replays the same tokens with no LLM call."""
    if path and path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))["tokens"]
        except (ValueError, KeyError, OSError):
            return None
    return None


def _save_cache(path: Path | None, tokens: list[str]) -> None:
    if path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"tokens": tokens}, indent=2), encoding="utf-8")


def parse_probe(sandbox_output: str) -> dict | None:
    """Extract the ``DELTAPOV_PROBE{...}`` JSON diagnostic from sandbox stdout.
    Returns the parsed dict, or None if absent / unparseable. If stdout carries
    more than one probe line (accumulated across repair rounds), the NEWEST
    (last) one wins."""
    matches = re.findall(re.escape(_PROBE_MARKER) + r"(\{.*\})", sandbox_output or "")
    if not matches:
        return None
    try:
        return json.loads(matches[-1])
    except (ValueError, TypeError):
        return None


def build_repair_feedback(*, reason_code, probe, tried_metachars, guard_delta):
    """Structured, replayable feedback for one failed round.

    ``reached_observation_point`` drives the hint: a throw / unresolved target is
    a reachability (call-shape) problem; reached-but-no-marker is a value problem
    (widen/alter the metachar). No static taint is consulted --- reachability is
    the dynamic signal from the probe.
    """
    probe = probe or {}
    reached = bool(probe.get("reached")) and not probe.get("threw")
    if not reached:
        hint = ("The target did not reach the observation point (threw or did not "
                "resolve): fix the call-shape / invoked export, not the metachar.")
    else:
        hint = ("The target ran but the marker did not appear: the metachar was "
                "neutralised. Propose a different shell metachar/substitution the "
                "guard leaves unhandled.")
    return {
        "reason_code": reason_code,
        "reached_observation_point": reached,
        "threw": probe.get("threw"),
        "tried_metachars": list(tried_metachars),
        "guard_delta": list(guard_delta),
        "hint": hint,
    }


_CMDINJ_PROMPT = """\
You are proposing the NEXT shell metachar tokens for a property-based test that \
tries to make an external caller's command run a marker command. The current \
token list did not trigger. Use the feedback to choose tokens the guard leaves \
unhandled.

Guard delta from the fix (verbatim, may contain noise):
{guard}

History of prior rounds (what was tried and what happened):
{memory}

Current metachar tokens (JSON): {current}

Propose up to {k} ADDITIONAL short metachar/substitution tokens (e.g. newline, \
backtick, $(), not already listed) likely to survive the guard. Return ONLY a \
JSON array of strings.
"""


def _parse_str_array(raw, current, k):
    m = re.search(r"\[.*\]", raw or "", re.S)
    if not m:
        return []
    try:
        arr = json.loads(m.group(0))
    except (ValueError, TypeError):
        return []
    cur, out = set(map(str, current)), []
    for x in arr:
        if isinstance(x, str) and x and x not in cur and x not in out:
            out.append(x)
        if len(out) >= k:
            break
    return out


def make_cmdinj_feedback_adjuster(llm, *, memory, guard_delta, max_tokens=8,
                                  cache_path=None):
    """Build an ``adjuster(spec)->list[dict]`` that widens ``metachar_domain``
    with LLM tokens chosen FROM the round history + guard delta. This is the
    per-round feedback lever (distinct from make_llm_adjuster, which proposes
    once, memory-blind). Fails safe to ``[]`` on any parse / API error.

    Tokens are cached to ``cache_path`` (a JSON file), so a re-run replays the
    same proposal with NO LLM call (0 cost, byte-identical) --- so results
    can be reproduced offline. Mirror of ``llm_reflect.make_llm_adjuster``.
    """
    cache_path = Path(cache_path) if cache_path else None

    def adjuster(spec: dict) -> list[dict]:
        current = list(spec.get("metachar_domain", []))
        tokens = _load_cache(cache_path)
        if tokens is None:
            # Whole build+call+parse inside try so the "fails safe on any error"
            # contract holds even if memory/spec carries a non-serialisable value.
            try:
                prompt = _CMDINJ_PROMPT.format(
                    guard=" ".join(map(str, guard_delta))[:600] or "(none recovered)",
                    memory=json.dumps(memory, ensure_ascii=False, default=str)[:1200] or "(first round)",
                    current=json.dumps(current, default=str), k=max_tokens)
                tokens = _parse_str_array(llm(prompt), current, max_tokens)
            except Exception:
                tokens = []
            _save_cache(cache_path, tokens)
        widened = current + [t for t in tokens if t not in current]
        return [] if widened == current else [{**spec, "metachar_domain": widened}]
    return adjuster


def run_witness_repair(*, base_spec, executor, llm, guard_delta,
                       max_rounds=5, probe_runner=None, budget=None, cache_dir=None):
    """Per-round feedback repair loop (layer ``L_repair``).

    ``executor(spec) -> verdict`` runs one spec under the authoritative oracle
    (verdict has ``.success`` and ``.extra['reason_code']``; optionally
    ``.extra['sandbox_output']`` carrying the probe line). ``probe_runner(spec,
    witness) -> probe_dict`` (optional) supplies dynamic reachability; if None,
    reachability is parsed from ``verdict.extra['sandbox_output']``. Returns
    ``(final_verdict, memory_trace)``.

    Within-case memory only; no cross-case state. ``budget`` (BudgetGuard) is
    checked before each LLM call. Only a genuine ``no_witness_in_domain`` miss is
    retried (infra fails break, mirroring run_pbt_reflect --- keep plumbing noise
    out of the metric).
    """
    spec = dict(base_spec)
    memory: list[dict] = []
    verdict = executor(spec)
    tried = list(base_spec.get("metachar_domain", []))
    rounds = 1
    fb = _feedback_from(verdict, tried, guard_delta, probe_runner, spec)
    memory.append({"round": rounds, **fb})
    # Base-run stop must be computed here, not hard-coded "max_rounds": with
    # max_rounds=1 the loop body never runs, so an infra fail on the base run
    # would otherwise be mislabelled "max_rounds" and distort the aggregated results
    # (plumbing noise counted as a full-budget attempt).
    if verdict.success:
        stop = "success"
    elif fb.get("reason_code") not in (None, "no_witness_in_domain"):
        stop = "infra"
    else:
        stop = "max_rounds"

    while not verdict.success and rounds < max_rounds:
        if fb.get("reason_code") not in (None, "no_witness_in_domain"):
            stop = "infra"                          # infra fail --- do not retry
            break
        if budget is not None:
            budget.check()
        # Per-round cache file: the round-``rounds`` memory is reconstructed
        # identically on replay, so keying the cache by round replays the exact
        # proposal with no LLM call (0 cost). ``rounds`` is distinct per iteration.
        cp = (Path(cache_dir) / f"round{rounds}.json") if cache_dir else None
        adj = make_cmdinj_feedback_adjuster(llm, memory=memory,
                                            guard_delta=guard_delta, cache_path=cp)
        nxt = adj(spec)
        # No NEW distinct spec this round: the adjuster is dry. Re-running the same
        # spec is deterministic (same verdict) and would waste a round + a Docker
        # run while inflating the round count. Stop and record it, so
        # aggregation can tell "ran the full budget" from "dried early".
        if not nxt:
            stop = "dry"
            break
        spec = nxt[0]
        rounds += 1
        verdict = executor(spec)
        tried = list(spec.get("metachar_domain", []))
        fb = _feedback_from(verdict, tried, guard_delta, probe_runner, spec)
        memory.append({"round": rounds, **fb})
        stop = "success" if verdict.success else "max_rounds"

    if verdict.extra is not None:
        verdict.extra["repair_rounds"] = rounds
        verdict.extra["repair_stop"] = stop
    return verdict, memory


_BLIND_PROMPT = """\
[sample {nonce}] Propose up to {k} short shell metachar/substitution tokens \
(e.g. newline, backtick, $()) for a property-based test that tries to make an \
external caller run a marker command. Guard delta (verbatim): {guard}
Current tokens (JSON): {current}. Return ONLY a JSON array of strings.
"""


def run_blind_resample(*, base_spec, executor, llm, guard_delta, n=5,
                       max_tokens=8, budget=None, cache_dir=None):
    """Matched-budget control (layer ``L_repair_blind``): N independent no-feedback
    attempts, diversity from a prompt NONCE (never temperature, never memory).
    Returns ``(best_verdict, attempts_used)``; also stamps
    ``verdict.extra['resample_stop']`` (success | infra | exhausted) and
    ``['resample_attempts']``. Success = any attempt triggers.

    Shows whether the feedback loop beats blind resampling at equal budget.
    Two points on how it relates to the feedback loop:
      * *stateless* — each attempt tests base + THIS attempt's tokens only; a
        winning token is never carried across attempts (the loop accumulates them). Blind =
        no memory, by design.
      * *same infra handling* — as in the loop, an infra fail (reason not None/no_witness)
        stops the run and is labelled ``"infra"`` so aggregation can exclude the
        case from BOTH arms identically (keep plumbing noise out of the metric).
    Call with ``n`` equal to the loop's ``max_rounds`` and the same ``max_tokens`` for a fair budget.
    """
    current = list(base_spec.get("metachar_domain", []))
    verdict = None
    stop = "exhausted"
    used = n
    for i in range(n):
        if budget is not None:
            budget.check()
        # Per-nonce cache: attempt ``i``'s prompt is a pure function of the nonce,
        # so keying by nonce replays the same tokens with no LLM call (0 cost).
        cp = (Path(cache_dir) / f"nonce{i}.json") if cache_dir else None
        tokens = _load_cache(cp)
        if tokens is None:
            prompt = _BLIND_PROMPT.format(
                nonce=i, k=max_tokens, current=json.dumps(current, default=str),
                guard=" ".join(map(str, guard_delta))[:400] or "(none)")
            try:
                tokens = _parse_str_array(llm(prompt), current, max_tokens)
            except Exception:
                tokens = []
            _save_cache(cp, tokens)
        spec = {**base_spec,
                "metachar_domain": current + [t for t in tokens if t not in current]}
        verdict = executor(spec)
        if verdict.success:
            stop, used = "success", i + 1
            break
        reason = (verdict.extra or {}).get("reason_code")
        if reason not in (None, "no_witness_in_domain"):
            stop, used = "infra", i + 1     # as in the feedback loop: stop on infra errors
            break
    if verdict is not None and verdict.extra is not None:
        verdict.extra["resample_stop"] = stop
        verdict.extra["resample_attempts"] = used
    return verdict, used


def _feedback_from(verdict, tried, guard_delta, probe_runner, spec):
    if verdict.success:
        return {"reason_code": "confirmed", "reached_observation_point": True,
                "tried_metachars": tried, "guard_delta": list(guard_delta),
                "hint": "confirmed"}
    if probe_runner is not None:
        probe = probe_runner(spec, {})
    else:
        # Fallback is TEST-ONLY: execute_spec never puts a probe line in .extra, so
        # the harness always passes probe_runner. Unit-test fakes use this path.
        probe = parse_probe((verdict.extra or {}).get("sandbox_output", ""))
    return build_repair_feedback(
        reason_code=(verdict.extra or {}).get("reason_code"),
        probe=probe, tried_metachars=tried, guard_delta=guard_delta)
