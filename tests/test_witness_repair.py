from deltapov.synthesis.witness_repair import (
    build_repair_feedback, make_cmdinj_feedback_adjuster, parse_probe,
    run_blind_resample, run_witness_repair)


class _FakeVerdict:
    def __init__(self, success, reason, output=""):
        self.success = success
        self.extra = {"reason_code": reason, "sandbox_output": output}
        self.failure_class = reason


def test_parse_probe_reads_json_line():
    out = 'noise\nDELTAPOV_PROBE{"reached": true, "threw": null, "marker": false}\n'
    p = parse_probe(out)
    assert p == {"reached": True, "threw": None, "marker": False}


def test_parse_probe_missing_returns_none():
    assert parse_probe("no probe here") is None


def test_parse_probe_malformed_json_returns_none():
    assert parse_probe("DELTAPOV_PROBE{not: valid, json}") is None


def test_parse_probe_takes_newest_when_multiple():
    out = ('DELTAPOV_PROBE{"reached": false, "threw": null, "marker": false}\n'
           'DELTAPOV_PROBE{"reached": true, "threw": null, "marker": true}\n')
    assert parse_probe(out) == {"reached": True, "threw": None, "marker": True}


def test_feedback_classifies_reachability_miss():
    # call threw -> reachability / call-shape problem, not a value problem
    fb = build_repair_feedback(
        reason_code="no_witness_in_domain",
        probe={"reached": False, "threw": "mod is not a function", "marker": False},
        tried_metachars=[";"], guard_delta=["if (/[;&|]/.test(h)) throw"])
    assert fb["reached_observation_point"] is False
    assert "call-shape" in fb["hint"].lower() or "reach" in fb["hint"].lower()
    assert fb["tried_metachars"] == [";"]


def test_feedback_classifies_value_miss():
    # reached, no throw, no marker -> value-level (wrong metachar), suggest new sep
    fb = build_repair_feedback(
        reason_code="no_witness_in_domain",
        probe={"reached": True, "threw": None, "marker": False},
        tried_metachars=[";", "|"], guard_delta=["if (/[;&|]/.test(h)) throw"])
    assert fb["reached_observation_point"] is True
    assert "metachar" in fb["hint"].lower()


def test_feedback_reached_but_threw_is_reachability():
    # target resolved and ran but then threw -> call-shape/reachability, not value
    fb = build_repair_feedback(
        reason_code="no_witness_in_domain",
        probe={"reached": True, "threw": "boom", "marker": False},
        tried_metachars=[";"], guard_delta=[])
    assert fb["reached_observation_point"] is False
    assert "call-shape" in fb["hint"].lower() or "reach" in fb["hint"].lower()


def test_cmdinj_adjuster_uses_feedback_and_memory():
    calls = []
    def fake_llm(prompt):
        calls.append(prompt)
        return '["\\n", "$("]'          # propose newline + cmd-subst
    memory = [{"round": 1, "tried_metachars": [";"],
               "reached_observation_point": True, "hint": "propose different metachar"}]
    adj = make_cmdinj_feedback_adjuster(fake_llm, memory=memory,
                                        guard_delta=["if (/[;&|]/.test(h)) throw"])
    spec = {"cwe": "CWE-78", "metachar_domain": [";"], "seed": 1}
    out = adj(spec)
    assert out and "\n" in out[0]["metachar_domain"]     # widened with proposal
    assert "$(" in out[0]["metachar_domain"]
    assert ";" in out[0]["metachar_domain"]              # originals kept
    # the memory + guard must actually be in the prompt (real feedback, not blind)
    assert "round" in calls[0].lower() and "[;&|]" in calls[0]


def test_cmdinj_adjuster_failsafe_empty_on_bad_json():
    adj = make_cmdinj_feedback_adjuster(lambda p: "not json", memory=[], guard_delta=[])
    assert adj({"cwe": "CWE-78", "metachar_domain": [";"], "seed": 1}) == []


def test_cmdinj_adjuster_failsafe_when_llm_raises():
    def boom(prompt):
        raise RuntimeError("api down")
    adj = make_cmdinj_feedback_adjuster(boom, memory=[], guard_delta=[])
    assert adj({"cwe": "CWE-78", "metachar_domain": [";"], "seed": 1}) == []


def test_repair_stops_on_success_and_records_memory():
    # round 1 miss (reached, no marker); round 2 success once newline added.
    seq = [
        _FakeVerdict(False, "no_witness_in_domain",
                     'DELTAPOV_PROBE{"reached": true, "threw": null, "marker": false}'),
        _FakeVerdict(True, "confirmed"),
    ]
    def fake_exec(spec):            # stands in for execute_spec(...drift_check=True)
        return seq.pop(0)
    def fake_llm(prompt):
        return '["\\n"]'
    v, trace = run_witness_repair(
        base_spec={"cwe": "CWE-78", "metachar_domain": [";"], "seed": 1},
        executor=fake_exec, llm=fake_llm, guard_delta=["/[;&|]/"],
        max_rounds=5)
    assert v.success is True
    assert len(trace) == 2                     # two rounds recorded
    assert trace[0]["reached_observation_point"] is True
    assert trace[1].get("round") == 2


def test_repair_caps_at_max_rounds_when_never_succeeds():
    # llm proposes a NEW distinct token each round, so the loop genuinely runs to
    # max_rounds (not stalling on a deduped repeat).
    fresh = iter(['["|"]', '["&"]', '["`"]', '["$("]'])
    def fake_exec(spec):
        return _FakeVerdict(False, "no_witness_in_domain",
                            'DELTAPOV_PROBE{"reached": true, "threw": null, "marker": false}')
    v, trace = run_witness_repair(
        base_spec={"cwe": "CWE-78", "metachar_domain": [";"], "seed": 1},
        executor=fake_exec, llm=lambda p: next(fresh), guard_delta=[], max_rounds=3)
    assert v.success is False
    assert len(trace) == 3
    assert v.extra["repair_stop"] == "max_rounds"
    assert v.extra["repair_rounds"] == 3
    assert len(trace) == v.extra["repair_rounds"]   # memory==rounds invariant


def test_repair_stops_early_when_adjuster_dry():
    # llm keeps proposing an already-present token -> dedup empty -> dry break.
    # Must NOT re-run the identical spec up to max_rounds (wasteful, and it would inflate the round count).
    def fake_exec(spec):
        return _FakeVerdict(False, "no_witness_in_domain",
                            'DELTAPOV_PROBE{"reached": true, "threw": null, "marker": false}')
    v, trace = run_witness_repair(
        base_spec={"cwe": "CWE-78", "metachar_domain": [";"], "seed": 1},
        executor=fake_exec, llm=lambda p: '[";"]', guard_delta=[], max_rounds=5)
    assert v.success is False
    assert len(trace) == 1                       # base run only; adjuster dry at round 1
    assert v.extra["repair_stop"] == "dry"


def test_repair_base_infra_labelled_infra_even_at_max_rounds_1():
    # max_rounds=1: loop body never runs; a base-run infra fail must still be
    # labelled "infra" (not "max_rounds") so aggregated results can exclude it.
    def fake_exec(spec):
        return _FakeVerdict(False, "sandbox_error", "")
    v, trace = run_witness_repair(
        base_spec={"cwe": "CWE-78", "metachar_domain": [";"], "seed": 1},
        executor=fake_exec, llm=lambda p: '["|"]', guard_delta=[], max_rounds=1)
    assert v.success is False
    assert len(trace) == 1
    assert v.extra["repair_stop"] == "infra"


def test_repair_breaks_on_infra_fail_without_retry():
    # a non-"no_witness_in_domain" reason must not be retried (mirror run_pbt_reflect)
    calls = {"n": 0}
    def fake_exec(spec):
        calls["n"] += 1
        return _FakeVerdict(False, "sandbox_error", "")
    v, trace = run_witness_repair(
        base_spec={"cwe": "CWE-78", "metachar_domain": [";"], "seed": 1},
        executor=fake_exec, llm=lambda p: '["|"]', guard_delta=[], max_rounds=5)
    assert v.success is False
    assert calls["n"] == 1                      # base run only, no retry
    assert len(trace) == 1


def test_blind_resample_best_of_n_and_no_memory_in_prompt():
    prompts = []
    def fake_llm(prompt):
        prompts.append(prompt)
        return '["|"]' if len(prompts) < 3 else '["\\n"]'   # 3rd sample proposes newline
    outcomes = iter([False, False, True])
    def fake_exec(spec):
        ok = next(outcomes)
        # genuine value-miss reason on failure (NOT an infra reason, which would
        # stop the run early).
        return _FakeVerdict(ok, "confirmed" if ok else "no_witness_in_domain")
    v, n = run_blind_resample(
        base_spec={"cwe": "CWE-78", "metachar_domain": [";"], "seed": 1},
        executor=fake_exec, llm=fake_llm, guard_delta=["/x/"], n=5)
    assert v.success is True
    assert n == 3                                  # stopped at first success
    assert v.extra["resample_stop"] == "success"
    # blind: prompts must differ only by a nonce, and carry NO round history
    assert all("round" not in p.lower() for p in prompts)
    assert prompts[0] != prompts[1]                # nonce makes them distinct


def test_blind_resample_exhausts_n_when_never_succeeds():
    calls = {"n": 0}
    def fake_exec(spec):
        calls["n"] += 1
        return _FakeVerdict(False, "no_witness_in_domain")
    v, n = run_blind_resample(
        base_spec={"cwe": "CWE-78", "metachar_domain": [";"], "seed": 1},
        executor=fake_exec, llm=lambda p: '["|"]', guard_delta=[], n=4)
    assert v.success is False
    assert n == 4 and calls["n"] == 4              # all N attempts used
    assert v.extra["resample_stop"] == "exhausted"


def test_blind_resample_stops_on_infra_like_a3():
    # On an infra failure the blind control must stop and label the run "infra",
    # as the feedback loop does, so the case can be excluded from BOTH arms.
    calls = {"n": 0}
    def fake_exec(spec):
        calls["n"] += 1
        return _FakeVerdict(False, "sandbox_error")
    v, n = run_blind_resample(
        base_spec={"cwe": "CWE-78", "metachar_domain": [";"], "seed": 1},
        executor=fake_exec, llm=lambda p: '["|"]', guard_delta=[], n=5)
    assert v.success is False
    assert n == 1 and calls["n"] == 1              # stopped on first infra fail
    assert v.extra["resample_stop"] == "infra"


# --- LLM cache: proposals replay from disk with NO further LLM call ---
# Reproducibility requires that a re-run replays the exact
# same tokens/verdict WITHOUT touching the API (0 cost, byte-identical). Mirror of
# llm_reflect.make_llm_adjuster's cache_path.

def _boom_llm(prompt):
    raise AssertionError("LLM called on a cache hit — replayability broken")


def test_cmdinj_adjuster_caches_tokens_and_replays_without_llm(tmp_path):
    cache = tmp_path / "round2.json"
    calls = []
    def fake_llm(prompt):
        calls.append(prompt)
        return '["\\n", "$("]'
    spec = {"cwe": "CWE-78", "metachar_domain": [";"], "seed": 1}
    adj1 = make_cmdinj_feedback_adjuster(fake_llm, memory=[], guard_delta=["/x/"],
                                         cache_path=cache)
    out1 = adj1(spec)
    assert cache.exists() and len(calls) == 1
    assert "\n" in out1[0]["metachar_domain"] and "$(" in out1[0]["metachar_domain"]
    # A NEW adjuster over the SAME cache must not call the llm, yet replay identically.
    adj2 = make_cmdinj_feedback_adjuster(_boom_llm, memory=[], guard_delta=["/x/"],
                                         cache_path=cache)
    assert adj2(spec) == out1


def test_cmdinj_adjuster_no_cache_path_still_calls_llm():
    # cache_path=None keeps the original behaviour (no persistence).
    calls = []
    adj = make_cmdinj_feedback_adjuster(lambda p: calls.append(p) or '["\\n"]',
                                        memory=[], guard_delta=[])
    adj({"cwe": "CWE-78", "metachar_domain": [";"], "seed": 1})
    assert len(calls) == 1


def test_blind_resample_caches_per_nonce_and_replays(tmp_path):
    calls = []
    def fake_llm(prompt):
        calls.append(prompt)
        return '["|"]' if len(calls) < 3 else '["\\n"]'
    # first run: one llm call per attempt until the 3rd succeeds
    outc = iter([False, False, True])
    def exec_a(spec):
        ok = next(outc)
        return _FakeVerdict(ok, "confirmed" if ok else "no_witness_in_domain")
    v1, n1 = run_blind_resample(
        base_spec={"cwe": "CWE-78", "metachar_domain": [";"], "seed": 1},
        executor=exec_a, llm=fake_llm, guard_delta=["/x/"], n=5, cache_dir=tmp_path)
    assert v1.success is True and n1 == 3 and len(calls) == 3
    assert (tmp_path / "nonce0.json").exists() and (tmp_path / "nonce2.json").exists()
    # replay with same cache_dir: 0 llm calls, same best-of-N outcome
    outc2 = iter([False, False, True])
    def exec_b(spec):
        ok = next(outc2)
        return _FakeVerdict(ok, "confirmed" if ok else "no_witness_in_domain")
    v2, n2 = run_blind_resample(
        base_spec={"cwe": "CWE-78", "metachar_domain": [";"], "seed": 1},
        executor=exec_b, llm=_boom_llm, guard_delta=["/x/"], n=5, cache_dir=tmp_path)
    assert v2.success is True and n2 == 3


def test_witness_repair_caches_rounds_and_replays_without_llm(tmp_path):
    def make_exec():
        seq = [
            _FakeVerdict(False, "no_witness_in_domain",
                         'DELTAPOV_PROBE{"reached": true, "threw": null, "marker": false}'),
            _FakeVerdict(True, "confirmed"),
        ]
        return lambda spec: seq.pop(0)
    v1, t1 = run_witness_repair(
        base_spec={"cwe": "CWE-78", "metachar_domain": [";"], "seed": 1},
        executor=make_exec(), llm=lambda p: '["\\n"]', guard_delta=["/x/"],
        max_rounds=5, cache_dir=tmp_path)
    assert v1.success is True and len(t1) == 2
    assert (tmp_path / "round1.json").exists()      # the round-1 proposal cached
    # replay: the round-2 proposal comes from cache, llm must not be called
    v2, t2 = run_witness_repair(
        base_spec={"cwe": "CWE-78", "metachar_domain": [";"], "seed": 1},
        executor=make_exec(), llm=_boom_llm, guard_delta=["/x/"],
        max_rounds=5, cache_dir=tmp_path)
    assert v2.success is True and len(t2) == 2
