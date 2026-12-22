import json

from deltapov.dte.taint_signature import TaintSignature
from deltapov.synthesis.strategies.proto_pollution import ProtoPollutionStrategy
from deltapov.synthesis.pbt_generator import PBTGenerator


def test_spec_falls_back_to_dangerous_keys_when_delta_empty():
    sig = TaintSignature(cve_id="CVE-X", cwe="CWE-1321", package="lodash", delta=[])
    spec = ProtoPollutionStrategy().build_generator_spec(sig)
    assert spec["cwe"] == "CWE-1321"
    assert spec["key_domain"] == ["__proto__", "constructor", "prototype"]
    assert spec["bias"] == {"delta_keys": 3, "random": 1}
    assert spec["value_domain"] == "string"
    assert spec["depth"] == 2
    assert spec["property_id"] == "proto_pollution_invariant"
    assert spec["target"] == {"package": "lodash"}
    assert spec["seed"] == 8821345


def test_spec_is_deterministic():
    sig = TaintSignature(cve_id="CVE-X", cwe="CWE-1321", package="lodash", delta=[])
    s = ProtoPollutionStrategy()
    assert s.build_generator_spec(sig) == s.build_generator_spec(sig)


def test_spec_honors_explicit_seed():
    sig = TaintSignature(cve_id="CVE-X", cwe="CWE-1321", package="lodash", delta=[])
    spec = ProtoPollutionStrategy().build_generator_spec(sig, seed=42)
    assert spec["seed"] == 42


def test_dotpath_arg_order_flows_into_spec():
    sig = TaintSignature(cve_id="CVE-X", cwe="CWE-1321", package="dot-object", delta=[])
    intro = {"api": "set", "invocation": "dotpath_set",
             "dotpath_arg_order": ["path", "val", "obj"]}
    spec = ProtoPollutionStrategy().build_generator_spec(sig, introspection=intro)
    assert spec["property_id"] == "proto_pollution_dotpath"
    assert spec["dotpath_arg_order"] == ["path", "val", "obj"]


def test_dotpath_arg_order_absent_for_non_dotpath():
    # merge-shape sink: the arg-order field is irrelevant and must not appear.
    sig = TaintSignature(cve_id="CVE-X", cwe="CWE-1321", package="lodash", delta=[])
    intro = {"invocation": "merge", "dotpath_arg_order": ["path", "val", "obj"]}
    spec = ProtoPollutionStrategy().build_generator_spec(sig, introspection=intro)
    assert "dotpath_arg_order" not in spec


def test_replay_pov_honors_dotpath_arg_order():
    s = ProtoPollutionStrategy()
    base = {"cwe": "CWE-1321", "property_id": "proto_pollution_dotpath",
            "target": {"package": "dot-object", "api": "set"}}
    witness = {"key": "__proto__"}
    # path-first (dot-object): set(path, val, obj)
    pov_pf = s.build_replay_pov({**base, "dotpath_arg_order": ["path", "val", "obj"]}, witness)
    assert 'target("__proto__._dt_pov_canary", true, {})' in pov_pf
    # default obj-first: set(obj, path, val)
    pov_of = s.build_replay_pov(base, witness)
    assert 'target({}, "__proto__._dt_pov_canary", true)' in pov_of


def test_replay_pov_handles_dotted_api():
    s = ProtoPollutionStrategy()
    spec = {"cwe": "CWE-1321", "property_id": "proto_pollution_dotpath",
            "target": {"package": "object-path", "api": "withInheritedProps.set"}}
    pov = s.build_replay_pov(spec, {"key": "__proto__"})
    assert 'const target = mod["withInheritedProps"]["set"]' in pov


def test_render_harness_injects_spec_json():
    spec = {"cwe": "CWE-1321", "key_domain": ["__proto__"], "seed": 7}
    rendered = PBTGenerator().render_harness(spec)
    assert "__SPEC_JSON__" not in rendered
    assert json.dumps(spec) in rendered
    assert "require('fast-check')" in rendered
