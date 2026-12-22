"""PyPI transfer probe: the four-phase loop re-implemented for Python packages.

Separate from the npm path on purpose. It shares the extraction *shape* --
filter added diff lines by a language-specific guard predicate, harvest the
trigger alphabet from what survives -- but none of the execution substrate:
Hypothesis instead of fast-check, ``pip install`` instead of ``npm install``,
Python-idiom guards instead of JavaScript ones. See results/CLAIMS.md, C4.
"""
