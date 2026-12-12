# Targets: test, coverage, benchmark.
PY ?= python
COV_MIN ?= 80

.PHONY: test coverage benchmark

test:
	$(PY) -m pytest -q

coverage:
	$(PY) -m pytest -q --cov=sharesift --cov-report=term-missing --cov-report=xml --cov-fail-under=$(COV_MIN)

# Regenerates the dev and hold-out corpora into the gitignored bench/_work/ and scores sharesift on
# them (results: bench/_work/results/{dev,holdout}.json). Third-party baselines (gitleaks, trufflehog,
# betterleaks, detect-secrets, Snaffler) are not installable in CI; their numbers live in BENCHMARK.md.
BENCH_DIR := bench/_work
benchmark:
	mkdir -p $(BENCH_DIR)/results
	$(PY) bench/make_corpus.py $(BENCH_DIR)/dev
	$(PY) bench/make_holdout.py $(BENCH_DIR)/holdout
	$(PY) bench/run_bench.py $(BENCH_DIR)/dev --label dev --tools sharesift --results-dir $(BENCH_DIR)/results
	$(PY) bench/run_bench.py $(BENCH_DIR)/holdout --label holdout --tools sharesift --results-dir $(BENCH_DIR)/results
