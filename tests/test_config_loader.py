"""index.csv -> CONFIG loader (run_batch_dispatch.load_config).

The pipeline's CVE->package-facts map (28 entries) is read from the
dataset manifest ``dataset/npm/index.csv``. This pins it to a recorded baseline
(``fixtures_config_baseline.json``), so a CSV
edit that would silently change which cases run — or their pins / call-shape —
is caught. Regenerate the baseline deliberately if the pilot set really changes.
"""
import json
from pathlib import Path

from scripts.run_batch_dispatch import load_config

_BASELINE = json.loads(
    (Path(__file__).parent / "fixtures_config_baseline.json").read_text(encoding="utf-8")
)


def test_load_config_reproduces_baseline():
    # exactly the recorded baseline
    assert load_config() == _BASELINE


def test_load_config_only_in_config_rows():
    # exactly the 28 pilot entries; none of the other manifest rows leak in
    assert len(load_config()) == 28


def test_load_config_drops_reference_row_and_fixes_mislabel():
    cfg = load_config()
    assert "_claude_filled_for_reference" not in cfg      # junk reference row excluded
    assert cfg["CVE-2019-10788"]["pkg"] == "im-metadata"  # strider-git mislabel fixed
    assert cfg["CVE-2019-10744"]["ver"] == "4.17.4"       # pipeline pin, not advisory 4.17.10
    assert cfg["CVE-2019-5444"]["pkg"] == "serve-here"
