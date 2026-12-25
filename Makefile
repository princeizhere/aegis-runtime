PY = .venv/bin/python

setup: .venv sandbox      ## install and build
	$(PY) -m aegis.doctor

.venv: requirements.txt
	python3 -m venv .venv
	.venv/bin/pip install -q -r requirements.txt
	touch .venv

sandbox:
	$(MAKE) -C sandbox

masking: .venv            ## add the PDF name-finding model (about 1.5 GB)
	.venv/bin/pip install -q torch --index-url https://download.pytorch.org/whl/cpu
	.venv/bin/pip install -q -r requirements-masking.txt
	$(PY) -m aegis.pii

demo: sandbox             ## open the app on a throwaway synthetic workspace
	$(PY) -m aegis.server --demo

attacks: sandbox          ## run the attack suite in the terminal
	$(PY) -m aegis.gauntlet

test: sandbox
	$(PY) -m pytest -q tests

doctor:
	$(PY) -m aegis.doctor

.PHONY: setup sandbox masking demo attacks test doctor
