import sys
from pathlib import Path

# Tests import the ablation harness as ``scripts.<name>``: it lives in scripts/, not in
# the deltapov package. Put the repository root (not scripts/) on the path so the import
# resolves the same way it does for a documented ``python -m scripts....`` run,
# and so a scripts/ module can never shadow a stdlib or installed package of the same name.
_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
