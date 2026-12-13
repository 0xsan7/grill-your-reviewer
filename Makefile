# GrillYourReviewer ships stdlib-only; `make setup` creates a venv and
# installs the `grill` console script editable (no external deps).
PYTHON ?= python3
GRILL_BIN := $(shell if [ -x .venv/bin/grill ]; then echo .venv/bin/grill; else echo "$(PYTHON) -m grill.cli"; fi)

.PHONY: setup test corpus run-demo serve leaderboard hardening clean-runs help

help:
	@echo "targets: setup test corpus run-demo serve leaderboard hardening clean-runs"

setup:
	@$(PYTHON) -c "import sys; assert sys.version_info >= (3, 11), sys.version; print('python ' + sys.version.split()[0] + ' OK')"
	$(PYTHON) -m venv .venv
	.venv/bin/python -m pip install -e .
	@echo "installed .venv/bin/grill — run 'make test' then 'make run-demo' then 'make serve'"

test:
	$(PYTHON) -m unittest discover -s tests -v

corpus:
	$(GRILL_BIN) corpus build
	$(GRILL_BIN) corpus list

run-demo:
	$(GRILL_BIN) corpus build
	$(GRILL_BIN) run --reviewer fake --prompt prompts/secure.md --run-id demo-secure --no-gate
	$(GRILL_BIN) baseline set --run runs/demo-secure
	$(GRILL_BIN) leaderboard

serve:
	$(GRILL_BIN) serve

leaderboard:
	$(GRILL_BIN) leaderboard

hardening:
	$(GRILL_BIN) hardening

clean-runs:
	rm -rf runs
