from scripts.ablation import reseed_seeds, LAYERS


def test_reseed_seeds_are_deterministic_and_distinct():
    s = reseed_seeds(base=8821345, n=5)
    assert len(s) == 5 and len(set(s)) == 5         # distinct
    assert reseed_seeds(base=8821345, n=5) == s     # deterministic (no RNG state)
    assert s[0] == 8821345                          # first seed is the base


def test_L0_reseed_layer_registered():
    # the layer exists and is a 0-LLM reseed entry with an n
    assert "L0_reseed" in LAYERS
    cfg = LAYERS["L0_reseed"]
    assert cfg["entry"] == "reseed" and cfg.get("adjuster") == "none"
    assert isinstance(cfg["n"], int) and cfg["n"] >= 1
