from scripts.ablation import is_repair_layer, cmdinj_eligible, needs_llm, LAYERS


def test_repair_layers_registered_and_detected():
    assert is_repair_layer("L_repair") and is_repair_layer("L_repair_blind")
    assert not is_repair_layer("L0")
    for L in ("L_repair", "L_repair_blind"):
        assert LAYERS[L]["entry"] == "cmdinj_repair"
        assert isinstance(LAYERS[L]["n"], int) and LAYERS[L]["n"] >= 1
    assert LAYERS["L_repair"]["mode"] == "feedback"
    assert LAYERS["L_repair_blind"]["mode"] == "blind"


def test_cmdinj_eligible_only_under_repair_layer():
    assert cmdinj_eligible("CWE-78", "L_repair") is True
    assert cmdinj_eligible("CWE-77", "L_repair_blind") is True
    assert cmdinj_eligible("CWE-78", "L0") is False           # not a repair layer
    assert cmdinj_eligible("CWE-1321", "L_repair") is False   # bounded not routed here


def test_repair_layers_need_llm():
    assert needs_llm("L_repair") and needs_llm("L_repair_blind")
    assert not needs_llm("L0")
