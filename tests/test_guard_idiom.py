"""Pins for the shared guard-delta predicate.

The study claims the extractor ports across ecosystems by changing only the guard
idiom. These tests pin what "only the idiom" means: the decision shape is one
function, the per-language patterns are a table, and the counts those patterns
produce over the shipped corpus do not drift silently.

The corpus counts matter most. Editing a pattern is allowed, but
it must be a deliberate edit that updates the number here, because the guard
filter feeds tab:dte and the guard-delta recovery figure.
"""
import glob
import io

import pytest

from deltapov.dte.guard_idiom import IDIOMS, GUARD_PY, GUARD_PY_SURVEY, is_security_guard


# --------------------------------------------------------------- idiom table
def test_idiom_table_holds_exactly_the_three_documented_idioms():
    assert sorted(IDIOMS) == ["js", "py", "py-survey"]


def test_unknown_idiom_is_rejected_by_name():
    with pytest.raises(ValueError) as e:
        is_security_guard("anything", idiom="ruby")
    assert "ruby" in str(e.value)


def test_exported_patterns_are_the_table_entries():
    assert GUARD_PY is IDIOMS["py"]["positive"][0]
    assert GUARD_PY_SURVEY is IDIOMS["py-survey"]["positive"][0]


# ------------------------------------------------------- javascript idiom
@pytest.mark.parametrize("line", [
    'if (key === "__proto__") return;',          # literal comparison
    "  obj.constructor.prototype = x;",          # security token
    "  if (!path.startsWith(base)) return;",     # validation call
    '  throw new Error("invalid key");',         # throw with a literal
    "  if (p.indexOf('..') !== -1) return;",     # traversal token
])
def test_js_keeps_each_positive_family(line):
    assert is_security_guard(line) is True


@pytest.mark.parametrize("line", [
    "  const n = items.length;",
    "  return a + b;",
    "  let i = 0;",
])
def test_js_drops_ordinary_lines(line):
    assert is_security_guard(line) is False


def test_js_noise_filter_beats_a_positive_match():
    # the line names a pollution token, but logging is noise and wins
    assert is_security_guard('console.log("__proto__", key);') is False


def test_js_is_the_default_idiom():
    line = 'if (key === "__proto__") return;'
    assert is_security_guard(line) == is_security_guard(line, idiom="js")


# ----------------------------------------------------------- python idioms
@pytest.mark.parametrize("line", [
    'if part.startswith("__") and part.endswith("__"):',
    "    raise ValueError(key)",
    "    assert key not in RESTRICTED",
    "    if key == obj.__class__:",
])
def test_py_keeps_the_dunder_gateway_families(line):
    assert is_security_guard(line, idiom="py") is True


@pytest.mark.parametrize("line", ["    x = 1", "    return value", "    total += n"])
def test_py_drops_ordinary_lines(line):
    assert is_security_guard(line, idiom="py") is False


@pytest.mark.parametrize("line", [
    "    path = os.path.normpath(user)",       # path normalisation
    "    cmd = shlex.quote(arg)",              # shell quoting
    "    p = subprocess.Popen(argv)",          # sink family
    "    name = name.lstrip('/')",
])
def test_py_survey_adds_the_path_and_shell_families(line):
    # the survey spans path traversal and command injection; the per-case
    # class-pollution idiom deliberately does not
    assert is_security_guard(line, idiom="py-survey") is True
    assert is_security_guard(line, idiom="py") is False


def test_py_survey_is_a_superset_of_py_on_synthetic_lines():
    for line in ['if part.startswith("__"):', "    raise ValueError(k)",
                 "    assert k not in R", "    if k == o.__class__:"]:
        assert is_security_guard(line, idiom="py-survey") is True


# --------------------------------------------------------------- the corpus
def _added_lines(pattern):
    files = sorted(glob.glob(pattern))
    if not files:
        pytest.skip(f"corpus not present at {pattern}")
    out = []
    for f in files:
        for ln in io.open(f, encoding="utf-8", errors="replace"):
            if ln.startswith("+") and not ln.startswith("+++"):
                out.append(ln[1:])
    return files, out


def test_js_guard_count_over_the_npm_corpus_is_pinned():
    files, added = _added_lines("dataset/npm/*/patch.diff")
    assert (len(files), len(added)) == (105, 3077)
    assert sum(1 for ln in added if is_security_guard(ln)) == 528


def test_python_guard_counts_over_the_pypi_corpus_are_pinned():
    files, added = _added_lines("dataset/pypi/CVE-*/patch.diff")
    assert (len(files), len(added)) == (111, 6715)
    assert sum(1 for ln in added if is_security_guard(ln, idiom="py")) == 807
    assert sum(1 for ln in added if is_security_guard(ln, idiom="py-survey")) == 1057


def test_py_survey_is_a_superset_of_py_over_the_whole_corpus():
    _, added = _added_lines("dataset/pypi/CVE-*/patch.diff")
    narrower = [ln for ln in added if is_security_guard(ln, idiom="py")]
    assert narrower, "expected the narrow idiom to match something"
    assert all(is_security_guard(ln, idiom="py-survey") for ln in narrower)
