PYTHON := poetry run python

.PHONY: install install-deps associate reauthorize test

install: install-deps associate

install-deps:
	poetry lock --no-update
	poetry install --no-interaction --no-root

associate: install-deps
	$(PYTHON) scripts/read_secret.py --associate-only

reauthorize: install-deps
	$(PYTHON) scripts/read_secret.py --associate-only --reauthorize

test: install-deps
	poetry check
	$(PYTHON) -m py_compile scripts/read_secret.py scripts/validate_skill.py
	$(PYTHON) -m unittest discover -s tests
	$(PYTHON) scripts/read_secret.py --help >/dev/null
	$(PYTHON) scripts/validate_skill.py .
