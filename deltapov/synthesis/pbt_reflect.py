"""REFLECT phase — the last of the four phases, minimal deterministic baseline.

On a ``no_witness_in_domain`` outcome, REFLECT re-runs the PBT generator with a
*mutated* spec drawn from a fixed escalation ladder, until a witness is confirmed
or the ladder is exhausted. Each round's spec + reason_code is recorded as a
trace.

Ablation design: this module is the **LLM-free baseline** (the ablation "REFLECT
off / rule-based" arm). An LLM-suggest variant replaces ``reflect_adjustments``
with model-proposed specs (the "LLM on" arm, see ``llm_reflect``).
Keeping the baseline deterministic means the reported success is reproducible from
``(spec ladder + seed)`` and not confounded by LLM variance.

The escalation ladder tries the patch-specific keys K_Δ first, then falls back to
the canonical structural-injection gadgets.
"""
from __future__ import annotations

import json
import logging
from typing import Optional

from deltapov.dte.taint_signature import TaintSignature
from deltapov.synthesis.pbt_execute import (
    _SENTINEL,
    _make_recorder,
    execute_spec,
    finalise_pbt_run,
)
from deltapov.synthesis.strategies.base import PoVStrategy
from deltapov.validator.docker_runner import DockerRunner
from deltapov.validator.verdict import Verdict

log = logging.getLogger(__name__)

# Canonical structural-injection gadgets — the keys that reach Object.prototype
# in JS regardless of which the patch happened to guard. REFLECT widens the
# patch-derived K_Δ with these as a fallback when the precise attempt misses.
# These three names are the only prototype-chain aliases in the ECMAScript object
# model, so the set is a language invariant, not a benchmark artifact.
# Source: Arteau, "Prototype Pollution Attack in NodeJS Application" (NorthSec
#   2018); MDN, "Object.prototype.__proto__" and "Object.prototype.constructor"
#   (https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Object/proto).
_CANONICAL_GADGETS = ["__proto__", "constructor", "prototype"]

# Canonical path-traversal escape segments — the encodings that bypass the common
# normalisers regardless of which one the patch installed (url-encoded separators,
# encoded dots, a double-segment that survives a single-pass strip, and double
# encoding). The path generator samples from ``segment_domain``, NOT ``key_domain``,
# so REFLECT must widen that field for CWE-22; widening ``key_domain`` on a path
# spec is inert — the generator never reads it.
# Source: OWASP, "Path Traversal"
#   (https://owasp.org/www-community/attacks/Path_Traversal); PortSwigger,
#   "File path traversal" (https://portswigger.net/web-security/file-path-traversal);
#   PayloadsAllTheThings, "Directory Traversal".
_CANONICAL_SEGMENTS = ["../", "..\\", "..%2f", "..%5c", "%2e%2e/", "%2e%2e%5c",
                       "....//", "..%252f"]

# Canonical shell metachars — the full separator/substitution menu, tried as a
# fallback when the patch-derived (unblocked) subset misses. Mirror of
# command_inject._SHELL_METACHARS; kept local so pbt_reflect has no strategy dep.
# The set is the standard OS-command-injection separator/substitution vocabulary:
# command separators (`;`, `|`, `&`, newline) and inline-execution forms
# (backtick, `$(...)`).
# Source: PortSwigger, "OS command injection"
#   (https://portswigger.net/web-security/os-command-injection); OWASP, "Command
#   Injection" (https://owasp.org/www-community/attacks/Command_Injection).
_CANONICAL_METACHARS = [";", "|", "&", "`", "$(", "\n"]


def reflect_adjustments(spec: dict) -> list[dict]:
    """Deterministic escalation ladder: specs to try next after a no-witness spec.

    Ordered least-to-most divergent from the patch-derived baseline. Returns NEW
    spec dicts (does not mutate ``spec``). Widens the domain field the generator
    actually consumes — ``key_domain`` for prototype pollution, ``segment_domain``
    for path traversal — and never adds a field the spec lacks (each class reads
    only its own domain field, so a cross-class field is an inert mutation).
    """
    ladder: list[dict] = []

    # 1) Widen the class-specific domain with its canonical fallback alphabet.
    #    The patch-derived domain (K_Δ / Δ-segments) may not name the actually
    #    reachable token — e.g. a patch that guards one vector of many.
    if "key_domain" in spec:                       # prototype pollution
        current = list(spec.get("key_domain", []))
        widened = list(dict.fromkeys(current + _CANONICAL_GADGETS))
        if widened != current:
            ladder.append({**spec, "key_domain": widened})
    elif "segment_domain" in spec:                 # path traversal
        current = list(spec.get("segment_domain", []))
        widened = list(dict.fromkeys(current + _CANONICAL_SEGMENTS))
        if widened != current:
            ladder.append({**spec, "segment_domain": widened})
    elif "metachar_domain" in spec:                # command injection
        current = list(spec.get("metachar_domain", []))
        widened = list(dict.fromkeys(current + _CANONICAL_METACHARS))
        if widened != current:
            ladder.append({**spec, "metachar_domain": widened})

    # 2) Broaden the value domain (string -> anything): some sinks coerce/branch
    #    on value type before reaching the write. (Proto specs only.)
    if spec.get("value_domain") == "string":
        ladder.append({**spec, "value_domain": "anything"})

    return ladder


def run_pbt_reflect(
    sig: TaintSignature,
    strategy: PoVStrategy,
    *,
    runner: Optional[DockerRunner] = None,
    seed: int = 8821345,
    version: Optional[str] = None,
    introspection: Optional[dict] = None,
    sandbox_package=_SENTINEL,
    max_rounds: int = 3,
    adjuster=reflect_adjustments,
    drift_check: bool = False,
    artifacts_dir=None,
    recorder=None,
) -> Verdict:
    """Run the PBT generator with REFLECT escalation. Returns the final Verdict
    with ``extra.reflect_trace`` (per-round spec + reason_code) and
    ``extra.reflect_rounds``.

    Stops on the first ``confirmed``, on any non-``no_witness_in_domain`` outcome
    (infra fails are not retried), or after ``max_rounds``.

    ``adjuster(spec) -> list[dict]`` proposes the next specs to try after a
    no-witness spec. Default = the deterministic ``reflect_adjustments`` (the
    "LLM off / rule" ablation arm). Pass ``llm_reflect.make_llm_adjuster(...)``
    for the "LLM on" arm. The entry point is otherwise byte-identical across
    arms, so the only lever that moves is the adjuster — clean ablation. Use
    ``max_rounds=1`` for the bare floor (L0: base spec, no escalation).
    """
    if not hasattr(strategy, "build_generator_spec"):
        raise ValueError(
            f"{type(strategy).__name__} has no build_generator_spec — "
            "PBT backend not implemented for this CWE yet"
        )

    recorder = _make_recorder(sig, artifacts_dir, recorder)
    runner = runner or DockerRunner()
    pkg = sig.package if sandbox_package is _SENTINEL else sandbox_package

    base_spec = strategy.build_generator_spec(sig, introspection=introspection, seed=seed)
    queue: list[dict] = [base_spec]
    seen: set[str] = set()
    trace: list[dict] = []
    verdict: Optional[Verdict] = None
    rounds = 0

    while queue and rounds < max_rounds:
        spec = queue.pop(0)
        key = json.dumps(spec, sort_keys=True)
        if key in seen:
            continue
        seen.add(key)
        rounds += 1

        verdict = execute_spec(sig, strategy, spec, runner=runner,
                               version=version, package=pkg, drift_check=drift_check)
        reason = verdict.extra.get("reason_code")
        trace.append({"round": rounds, "reason_code": reason,
                      "key_domain": spec.get("key_domain"),
                      "segment_domain": spec.get("segment_domain"),
                      "value_domain": spec.get("value_domain")})
        log.info("reflect round %d: %s", rounds, reason)

        if verdict.success:
            break
        # Only escalate on a genuine method miss; infra fails would just repeat.
        if reason != "no_witness_in_domain":
            break
        queue.extend(adjuster(spec))

    assert verdict is not None  # loop body runs at least once (queue seeded)
    verdict.extra["reflect_trace"] = trace
    verdict.extra["reflect_rounds"] = rounds
    finalise_pbt_run(recorder, sig, base_spec, verdict)
    return verdict


def _witness_error(verdict: Verdict):
    w = (verdict.extra or {}).get("witness") or {}
    return w.get("error") if isinstance(w, dict) else None


def run_reflect_routed(
    sig: TaintSignature,
    strategy: PoVStrategy,
    *,
    runner: Optional[DockerRunner] = None,
    seed: int = 8821345,
    version: Optional[str] = None,
    introspection: Optional[dict] = None,
    sandbox_package=_SENTINEL,
    max_domain_rounds: int = 3,
    adjuster=reflect_adjustments,
    reflector: str = "rule",
    llm=None,
    drift_check: bool = False,
    artifacts_dir=None,
    recorder=None,
    callshape_cache_path=None,
) -> Verdict:
    """REFLECT with reason-routed lever selection — observe the sandbox failure,
    diagnose which constraint is unmet, act on the matching lever:

      * server-start miss (the harness emitted an export descriptor but never
        bound a port) -> **call-shape lever**: ``propose_start`` re-invokes the
        package, then re-execute. Reachability is addressed first — widening the
        input domain is pointless until the sink is reachable.
      * no witness, server up / non-server shape -> **domain lever**: the
        ``adjuster`` escalation ladder over the class domain field.

    The routing itself is deterministic; no LLM decides which lever to use. An
    LLM is optional: ``reflector="llm"`` in the call-shape proposer
    and/or an LLM ``adjuster`` in the domain lever; with both off the run is
    LLM-free and reproducible from ``(spec ladder + seed)``.

    ``extra.reflect_trace`` records each step (lever + reason_code + error);
    ``extra.reflect_levers`` is the ordered list of levers acted on;
    ``extra.reflect_rounds`` is the number of acts after the base run.
    """
    from deltapov.synthesis.reflect_callshape import propose_start

    if not hasattr(strategy, "build_generator_spec"):
        raise ValueError(
            f"{type(strategy).__name__} has no build_generator_spec — "
            "PBT backend not implemented for this CWE yet"
        )

    recorder = _make_recorder(sig, artifacts_dir, recorder)
    runner = runner or DockerRunner()
    pkg = sig.package if sandbox_package is _SENTINEL else sandbox_package
    spec = strategy.build_generator_spec(sig, introspection=introspection, seed=seed)

    def _exec(s: dict) -> Verdict:
        return execute_spec(sig, strategy, s, runner=runner, version=version,
                            package=pkg, drift_check=drift_check)

    verdict = _exec(spec)
    trace = [{"round": 0, "lever": "base",
              "reason_code": verdict.extra.get("reason_code"),
              "error": _witness_error(verdict)}]

    callshape_tried = False
    dom_queue: Optional[list] = None
    dom_seen: set[str] = set()
    dom_rounds = 0
    rounds = 0

    while not verdict.success:
        reason = verdict.extra.get("reason_code")
        # Only retry a genuine method miss; infra fails would just repeat
        # and would count infrastructure errors as method failures.
        if reason != "no_witness_in_domain":
            break

        witness = (verdict.extra or {}).get("witness") or {}
        err = witness.get("error") if isinstance(witness, dict) else None
        exports = witness.get("exports") if isinstance(witness, dict) else None

        if err and "server_no_listen" in err and exports and not callshape_tried:
            callshape_tried = True
            start = propose_start(exports, reflector=reflector, llm=llm,
                                  cache_path=callshape_cache_path)
            if not start:
                break
            spec = {**spec, "start": start}
            if recorder is not None:
                recorder.record_step("reflect_callshape", payload={
                    "reflector": reflector, "proposed_start": start,
                    "from_exports": exports})
            lever = f"callshape:{reflector}"
        else:
            if dom_rounds >= max_domain_rounds:
                break
            if dom_queue is None:
                dom_queue = list(adjuster(spec))
            if not dom_queue:
                break
            cand = dom_queue.pop(0)
            key = json.dumps(cand, sort_keys=True)
            if key in dom_seen:
                break
            dom_seen.add(key)
            spec = cand
            dom_rounds += 1
            lever = "domain"

        rounds += 1
        verdict = _exec(spec)
        trace.append({"round": rounds, "lever": lever,
                      "reason_code": verdict.extra.get("reason_code"),
                      "error": _witness_error(verdict)})

    verdict.extra["reflect_trace"] = trace
    verdict.extra["reflect_rounds"] = rounds
    verdict.extra["reflect_levers"] = [t["lever"] for t in trace[1:]]
    finalise_pbt_run(recorder, sig, spec, verdict)
    return verdict


__all__ = ["reflect_adjustments", "run_pbt_reflect", "run_reflect_routed"]
