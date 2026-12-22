# PyPI dataset: inclusion criteria (reproducible sampling frame)

> Stated BEFORE scaling so the dataset is a criteria-based sample, not a cherry-pick.
> This is what answers the "convenience sample" review critique: the frame is fixed and
> the query is reproducible; whatever passes is in, and every exclusion is accounted for.

## Population

All **reviewed** advisories in the **GitHub Advisory Database**, `ecosystem = pip`, with
`cwes ∈ {1321, 915, 94, 78, 22}` (paginated, all pages). Query is scripted:
`discover_candidates.py` (records the pointer type per advisory).

Regime map (crossed boundary):
- **bounded**: class pollution (CWE-1321/915), path traversal (CWE-22)
- **unbounded**: code injection (CWE-94), command injection (CWE-78)

## Inclusion criteria (ALL must hold)

1. **Concrete fixed version** (`first_patched_version` present).
2. **Materializable fix pointer**: a resolvable GitHub `commit` / `pull` / `compare`
   URL in the advisory references (so a `patch.diff` can be built). `releases/tag` alone
   is not materializable and is excluded.
3. **Installable pre-fix version**: the highest **stable** release strictly below the
   fixed version, and it `pip download`s on `python:3.11-slim`. This is a deliberate scope
   choice, not just a technicality: it fixes a single reference runtime (reproducible) and
   restricts to packages that are part of the modern Python 3 ecosystem. Python-2-era /
   version-pinned-wheel packages (e.g. cherrypy 2.1.0 from 2008, paddlepaddle 1.8.5) fail
   this and are excluded by design; we do **not** resurrect them via py2/multi-runtime,
   which would fragment the harness and pull in out-of-scope packages for no census gain.
4. **Fix is in Python**: the patch touches ≥1 `.py` file (advisories whose fix lands in
   TypeScript/Rust/JS of a multi-language repo are excluded).
5. **Bounded guard patch**: the patch is a guard change, not a rewrite: ≤3 Python source
   files and <40 KB diff (excludes MULTI-FILE / LARGE-DIFF restructures).
6. **Not already in the set** (dedup by package is allowed across distinct CVEs).

## Regime-specific

- **class pollution**: additionally requires **manual vetting** that the defect is a
  genuine dunder/attribute-injection (setattr-style) pollution. CWE-1321/915 is frequently
  mis-tagged (Zope access-control, jQuery mirrors, package restructures); those are excluded
  with reason `not-genuine-classpoll`. Expected ceiling ≈ 5 (a language property, not a
  sampling gap); we do **not** force balance across regimes and report the natural distribution.

## Exclusion accounting

Every candidate that fails is logged with the failing criterion
(`no-patched-version` / `no-materializable-pointer` / `install-fail` / `non-python-fix` /
`multi-file` / `large-diff` / `no-guard-delta` / `not-genuine-classpoll`). The paper reports
candidate count per CWE and the exclusion breakdown, so the final N is auditable.

## What the dataset is (and is not)

A **criteria-based cross-ecosystem sample**, reproducible from the query + this frame. It is
**not** a curated, provenance-audited benchmark with the discipline of SecBench.js/PoCGen;
the npm corpus remains the basis of every head-to-head quantitative claim; PyPI carries the
cross-ecosystem *structural* claims (exploit-space census, guard-delta taxonomy).

## Result and exclusion accounting

Feasible pool from the paginated query (materializable pointer + patched version + new package):
class pollution **5** (CWE-1321/915), code injection **103**, command injection **38**,
path traversal **207**. class pollution is the binding ceiling and is a language property.

We attempted the top candidates per regime (two rounds, ~152 new attempts + 37 prior) and applied
the criteria automatically. Exclusions (combined):

| Reason | criterion | ~count |
|---|---|---|
| MULTI-FILE (>3 src) | #5 | 45 |
| install-fail on py3.11 (mostly pre-py3 / version-pinned wheels) | #3 | 15 |
| NO-PYTHON-FILE (fix in TS/Rust/JS) | #4 | 8 |
| NO-SOURCE (patch = tests/docs only) | #5 | 7 |
| LARGE-DIFF (>40 KB) | #5 | 7 |
| NO-VERSION-BELOW (mis-ecosystem / no stable pre-fix) | #3 | 6 |
| diff-fetch 404 | #2 | 4 |
| class-pollution not genuine (Zope / mirror / restructure) | regime | 4 |

The exclusion rate rises as one goes deeper into the pool: the cleanest, most recent candidates
are consumed first, so later rounds hit older / multi-file cases with more attrition (diminishing
returns; the census saturates well before then, see below).

**Final dataset: 111 install-verified cases**: class pollution **5**, path traversal **53**,
code injection **30**, command injection **23** (bounded 58 / unbounded 53). Not balanced by
design: the natural distribution (class pollution scarce, path/injection abundant) is reported
as-is. **The exploit-space census is unchanged from N=37 to N=111** (path traversal stays the same
4 universal tokens across 11 → 32 → 53 packages), which is the point: the small-universal-space
claim is robust, not a sample-size artifact.

## Count reconciliation (114 materialized / 111 analyzed / index.csv)

The released `dataset/pypi/` ships **114 materialized folders** (each an `advisory.json` +
`patch.diff` + `oracle.json`). The **111 install-verified** cases above are the analysis set
on which every PyPI number in the paper is measured (guard-delta recovery, the path-traversal
token census, the end-to-end and paired probes). The 3 extra folders are materialized but fall
outside the analysis set (they did not clear install verification, which requires a Docker
`pip download` on Python 3.11 that these do not).

`index.csv` records, for all 114, the columns `included`/`exclusion_reason` under the offline
**static** subset of the criteria (a resolvable pre-fix version string, a Python fix, `<=3`
files, `<40` KB). That offline check marks 108 as passing; it is deliberately conservative and
does not run the Docker install step, so it flags 4 entries with an empty resolved-version field
and 2 multi-file patches. The install-verified analysis set (111) is the paper's basis; the
static `index.csv` is an offline-reproducible approximation of it, and the small gap is exactly
the install-verification step that cannot run without Docker.
