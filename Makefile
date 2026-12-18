.PHONY: install hooks lint typecheck test test-postgres security check demo smoke compose publish-help clean
PYTHON ?= python

install:
	$(PYTHON) -m pip install -c constraints.txt -e '.[dev,postgres]'

hooks:
	$(PYTHON) -m pre_commit install --install-hooks

lint:
	$(PYTHON) -m pre_commit run --all-files

typecheck:
	$(PYTHON) -m mypy --follow-imports=silent src/patreaper/domain.py src/patreaper/config.py src/patreaper/security.py

test:
	$(PYTHON) -m pytest -m 'not integration and not live' --cov=patreaper --cov-report=term-missing --cov-report=xml --junitxml=test-results.xml

test-postgres:
	PATREAPER_REQUIRE_POSTGRES_TESTS=1 $(PYTHON) -m pytest -m integration

security:
	$(PYTHON) -m bandit -r src/patreaper -c pyproject.toml -ll
	$(PYTHON) -m pip_audit -r requirements-postgres.txt --strict --progress-spinner off

check: lint typecheck test

demo:
	patreaper demo-init --directory .local
	patreaper --config .local/config.json scan

smoke:
	$(PYTHON) scripts/smoke.py

compose:
	$(PYTHON) scripts/prepare_compose.py
	docker compose --env-file .local/compose.env up --build -d

publish-help:
	$(PYTHON) scripts/publish_repository.py --help

clean:
	$(PYTHON) -c "import shutil; [shutil.rmtree(p, ignore_errors=True) for p in ('build', 'dist', '.pytest_cache', '.mypy_cache', '.ruff_cache')]"
