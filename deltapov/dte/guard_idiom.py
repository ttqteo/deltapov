"""The guard-delta predicate, shared by the npm path and the PyPI probe.

The study claims that the extractor works in both ecosystems by changing only the
guard idiom. This module is that claim in executable form: one predicate, one shape,
and a table of per-language patterns that is the only thing which differs.

The shape is: a line added by the fix carries patch-differential security
signal when it is not logging noise and matches at least one positive pattern.
``IDIOMS`` holds the per-language patterns; nothing else varies.

    >>> is_security_guard('if (key === "__proto__") throw new Error("bad")')
    True
    >>> is_security_guard('if part.startswith("__"):', idiom="py")
    True

The JavaScript idiom is deliberately UNDER-capturing for opaque custom
value-guards (``if(!allowPath(x))`` survives via ``allow[A-Z]``, but
``if(prefix !== base)`` does not). This limit is one of the findings: the
transformational guard-delta is not syntactically separable from ordinary
control flow. The Python idiom is a flat alternation with no noise filter,
which is how it was first written and is kept as-is so the PyPI numbers do not
move.
"""
from __future__ import annotations

import re

IDIOMS: dict[str, dict] = {
    # --- JavaScript / npm ---------------------------------------------------
    "js": {
        "noise": re.compile(r"console\.|\.log\("),
        "positive": [
            re.compile(r"(===|!==|==|!=)\s*['\"]"),                    # literal comparison
            re.compile(r"__proto__|constructor|prototype|hasOwnProperty"),  # security token
            re.compile(                                                # validation call
                r"isValid|sanitiz|escape|normaliz|startsWith|endsWith|indexOf|"
                r"\.test\(|\.match\(|RegExp|allow[A-Z]|\.\."
            ),
            re.compile(r"throw\b.*['\"]"),                             # throw with literal
        ],
    },
    # --- Python / PyPI ------------------------------------------------------
    "py": {
        "noise": None,
        "positive": [
            re.compile(r"(raise\b|^\s*if\s|assert\b|\.startswith\(|\.endswith\(|isascii|"
                       r"__\w+__|not\s+in\b|allow|deny|forbid|restrict)"),
        ],
    },
    # Dataset-wide survey: a strict superset of "py". The survey spans path
    # traversal and command injection as well, so it also has to catch the
    # path-normalisation and shell-quoting primitives those patches add. Kept
    # as its own idiom rather than folded into "py": widening "py" would move
    # the per-case PLAN numbers.
    "py-survey": {
        "noise": None,
        "positive": [
            re.compile(r"(raise\b|^\s*if\s|assert\b|\.startswith\(|\.endswith\(|isascii|"
                       r"__\w+__|not\s+in\b|isinstance|shlex|quote|allow|deny|forbid|"
                       r"restrict|sanitiz|escape|normpath|realpath|resolve|lstrip|whitelist|"
                       r"blacklist|check_unsafe|subprocess|Popen)"),
        ],
    },
}

#: The Python idiom as a single compiled pattern, for callers that need the
#: regex object rather than the predicate.
GUARD_PY = IDIOMS["py"]["positive"][0]

#: The dataset-wide survey idiom, likewise as a single compiled pattern.
GUARD_PY_SURVEY = IDIOMS["py-survey"]["positive"][0]


def is_security_guard(line: str, idiom: str = "js") -> bool:
    """True iff ``line`` carries patch-differential security signal.

    ``idiom`` selects the language patterns; the decision shape is identical
    across languages.
    """
    try:
        pats = IDIOMS[idiom]
    except KeyError:
        raise ValueError(f"unknown guard idiom {idiom!r}; have {sorted(IDIOMS)}") from None
    if pats["noise"] is not None and pats["noise"].search(line):
        return False
    return any(p.search(line) for p in pats["positive"])


__all__ = ["IDIOMS", "GUARD_PY", "GUARD_PY_SURVEY", "is_security_guard"]
