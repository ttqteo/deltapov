# DeltaPoV — main entry points; `make help` lists them.
# Every target has a plain `python` equivalent, shown above the recipe.
# `python -m` puts the working directory on sys.path, so no PYTHONPATH is needed;
# every recipe below is the plain command shown in the comment above it.
PY := python

# A small structural sample (proto + path) for the "random 5 cases" acceptance check.
SAMPLE := CVE-2019-10744 CVE-2018-3728 CVE-2020-8116 CVE-2017-16029 GHSA-m4vv-p6fq-jhqp

.PHONY: help smoke-test tables checksums reproduce reproduce-sample reproduce-main

help:
	@echo "smoke-test       unit + integration suite, no Docker"
	@echo "tables           regenerate the results tables from evidence"
	@echo "checksums        refresh SHA256SUMS after changing a tracked file"
	@echo "reproduce        CASE=<id>: one case end to end            (Docker)"
	@echo "reproduce-sample 5 cases, each verdict asserted            (Docker)"
	@echo "reproduce-main   L0 + L0_nodelta over the census           (Docker)"
	@echo ""
	@echo "results/CLAIMS.md maps every number in the paper to its source file."

# python -m pytest -q
smoke-test:
	$(PY) -m pytest -q

# python -m scripts.tables.build_results_tables
tables:
	$(PY) -m scripts.tables.build_results_tables
	$(PY) -m scripts.tables.build_paper_tables
	$(PY) -m scripts.tables.build_batch_breakdown
	$(PY) -m scripts.variance.alphabet_count
	$(PY) -m scripts.tables.labelfree_report
	$(PY) -m scripts.tables.pypi_paired_report

# python -m scripts.gen_checksums
# Run after changing any tracked file and before committing: the manifest
# hashes the working tree, so a stale SHA256SUMS ships a checkout that fails
# its own `sha256sum -c`.
checksums:
	$(PY) -m scripts.gen_checksums

# python -m scripts.reproduce_case <CASE>
# Exit 0 = reproduced, 1 = verdict mismatch, 2 = no recorded baseline (inconclusive).
reproduce:
	@test -n "$(CASE)" || (echo "set CASE=<id>, e.g. make reproduce CASE=CVE-2019-10744" && exit 2)
	$(PY) -m scripts.reproduce_case $(CASE)

reproduce-sample:
	@fail=0; for c in $(SAMPLE); do \
	  echo "==== reproduce $$c ===="; \
	  $(PY) -m scripts.reproduce_case $$c || fail=1; \
	done; \
	echo "==== reproduce-sample $$( [ $$fail -eq 0 ] && echo PASS || echo FAIL ) ===="; \
	exit $$fail

# The two authoritative floors behind C1/C2. Builds one sandbox image per package.
# Writes results/eval/{L0,L0_nodelta}.json.
reproduce-main:
	$(PY) -m scripts.ablation --layer L0 --eval
	$(PY) -m scripts.ablation --layer L0_nodelta --eval
