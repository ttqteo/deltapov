"""Repository paths for the scripts, resolved without assuming a directory depth.

Every script used to compute the repository root as ``Path(__file__).parents[1]``,
which is only correct while the file sits directly in ``scripts/``. Moving a script
one directory down silently redefined the root: nothing raised, the script simply
read and wrote the wrong tree. Walking up to the directory that holds
``pyproject.toml`` is depth-independent, so a script keeps working wherever it lives.

    from scripts._paths import ROOT
"""
from __future__ import annotations

from pathlib import Path

_MARKER = "pyproject.toml"


def find_root(start: Path | None = None) -> Path:
    """The repository root: the nearest ancestor directory holding pyproject.toml."""
    here = (start or Path(__file__)).resolve()
    for d in (here, *here.parents):
        if (d / _MARKER).is_file():
            return d
    raise RuntimeError(f"no {_MARKER} above {here}; run from inside the repository")


ROOT = find_root()
DATASET = ROOT / "dataset"
RESULTS = ROOT / "results"
def rel(path: str | Path) -> str:
    """A path as it should be printed: repo-relative, forward slashes.

    Console output is part of what readers compare, so it must not
    depend on where the repository sits or who checked it out. Paths outside the
    repository are printed unchanged.
    """
    p = Path(path)
    try:
        return p.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return str(p)
