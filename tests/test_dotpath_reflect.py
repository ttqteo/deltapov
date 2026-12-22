from deltapov.synthesis.dotpath_reflect import (
    llm_propose_dotpath, _api_candidates, ARG_ORDERS)

DESC = {"__self__": "function",
        "paths": ["__self__", "set", "get", "withInheritedProps.set",
                  "withInheritedProps.get"]}


def test_candidates_include_nested_paths():
    assert "withInheritedProps.set" in _api_candidates(DESC)
    assert "set" in _api_candidates(DESC)


def test_llm_proposes_nested_api():
    llm = lambda prompt: '{"api": "withInheritedProps.set", "arg_order": ["obj","path","val"]}'
    out = llm_propose_dotpath(DESC, "diff...", llm)
    assert out == {"api": "withInheritedProps.set", "arg_order": ["obj", "path", "val"]}


def test_llm_self_maps_to_empty_api():
    llm = lambda prompt: '{"api": "__self__", "arg_order": ["obj","path","val"]}'
    out = llm_propose_dotpath(DESC, "", llm)
    assert out["api"] == ""  # module export is the writer


def test_llm_rejects_api_not_in_descriptor():
    # hallucinated export -> rejected (degrade to no proposal, not arbitrary call)
    llm = lambda prompt: '{"api": "exec", "arg_order": ["obj","path","val"]}'
    assert llm_propose_dotpath(DESC, "", llm) is None


def test_llm_bad_arg_order_falls_back_to_default():
    llm = lambda prompt: '{"api": "set", "arg_order": ["nonsense"]}'
    out = llm_propose_dotpath(DESC, "", llm)
    assert out["arg_order"] == ["obj", "path", "val"]


def test_llm_empty_descriptor_returns_none():
    assert llm_propose_dotpath({}, "diff", lambda p: "{}") is None
