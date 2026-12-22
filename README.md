# DeltaPoV

DeltaPoV generates proofs of vulnerability (PoVs) for npm packages from a security advisory
and its fix commit. It was built to measure how much the LLM contributes: each LLM step can be
replaced by deterministic code. A PoV counts only if it works again in a separate replay.

It covers prototype pollution (CWE-1321), path traversal (CWE-22) and command injection
(CWE-77/78), and has a smaller PyPI experiment. The pipeline has four steps:

1. **Plan**: compare the vulnerable and the fixed source to find what the patch checks for.
2. **Implement**: build an input generator from that check.
3. **Execute**: run it against the real package in a Docker sandbox.
4. **Reflect**: if nothing triggers, change the inputs or the way the package is called, and retry.

## Main results

Advisories with a confirmed PoV, for prototype pollution and path traversal:

| Setting | Layer | Development (61) | Held-out (21) |
|---|---|---|---|
| No LLM, with the patch | `L0` | 32 | 0 |
| No LLM, without the patch | `L0_nodelta` | 33 | 3 |
| No LLM, code chooses how to call the package | `L_cs_rule_keep` | 34 | 0 |
| LLM chooses how to call the package: gpt-oss-120b | `L_cs_llm` | 34 | 1 |
| Same, DeepSeek V4.1 Flash | `L_cs_llm` | 34 | 1 |
| Same, Claude Opus 4.8 | `L_cs_llm` | 35 | 1 |

The held-out cases are hard for every setting. Command injection is reported separately in
`results/CLAIMS.md`.

## Setup

Python 3.11+. Docker is needed to run PoVs, but not to run the tests or read the results.

```bash
python -m pip install -e .
python -m pytest -q
```

Tests that need Docker, Joern or the Node harness dependencies are skipped if those are missing.
`requirements-lock.txt` has the exact package versions.

## Run one case

```bash
python -m scripts.reproduce_case CVE-2019-10744
```

This builds a Docker image for the package, runs the pipeline without an LLM, and compares the
verdict with the recorded one. Output goes to `results/reproduce/<case>/`: `pov.js` is the
generated PoV and `verdict.json` the result. The first run is slow because it builds the image.

## Run the experiments

```bash
python -m scripts.ablation --layer L0 --eval --out-root results-rerun          # with the patch
python -m scripts.ablation --layer L0_nodelta --eval --out-root results-rerun  # without the patch
python -m scripts.ablation --layer L_cs_llm --eval --out-root results-rerun    # with an LLM
```

`--out-root` keeps the recorded results from being overwritten. LLM layers need an API key: copy
`.env.example` to `.env` and fill in one provider (Groq, Gemini or OpenRouter). The DeepSeek and
Claude runs used River and Anthropic, see
[`scripts/extra_runs_nov/README.md`](scripts/extra_runs_nov/README.md). The layers are described in
`scripts/ablation.py`, the other scripts in [`scripts/README.md`](scripts/README.md).

## Results

[`results/CLAIMS.md`](results/CLAIMS.md) lists each reported number, the file it comes from and
the command that rebuilds it. It also lists the numbers that cannot be reproduced from this
repository. To recount the main numbers from the recorded files:

```bash
python -m scripts.analysis.check_paper_numbers
```

## Layout

- `deltapov/`: the pipeline, and `deltapov/pypi_probe/` for the PyPI experiment
- `scripts/`: experiments and tables
- `dataset/`: npm and PyPI cases (advisory, patch, and the check used by the oracle)
- `results/`: recorded results. The pipeline also reads `results/corpus/`, so do not delete it.
- `tests/`

## Safety

PoVs run in Docker containers without network access and only do harmless things, such as
creating a marker file in `/tmp` or reading a file inside the container. The packages installed in the images are real vulnerable versions, so
do not use them outside the sandbox.

## Citation

```bibtex
@misc{deltapov,
  author = {Tran, Tu Quang and Phan, The Duy},
  title  = {Measuring What the {LLM} Adds in an Agentic Pipeline for
            Proof-of-Vulnerability Generation},
  year   = {2027}
}
```

## License

See `LICENSE`. Patches and source excerpts from other packages keep their own licenses.
