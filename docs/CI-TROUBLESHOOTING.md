# CI diagnosis and verification (2026-12-07)

## Observed offline

The supplied source archive does not include `.git` history or hosted GitHub Actions job logs. A CI failure reported by GitHub **cannot be attributed to a particular step** from this archive alone. Do not confuse local success with a green hosted run.

- All four workflow files were parseable as YAML. Standard PyYAML `safe_load` incorrectly interprets the GitHub Actions `on` key as YAML 1.1 boolean `True`; `scripts/ci_preflight.py` uses a scoped loader to keep `on` as a string and validates required job dependencies and release gating.
- The offline repository safety check passed.
- The offline package/API smoke using `PYTHONPATH=src` passed.
- The local unit suite passed: 157 tests, with 5 integration/live deselections and 91.19% branch-aware coverage. (The original archive had 156 passing non-integration tests.)
- This execution environment has no Docker engine, Go tooling, live PostgreSQL, network access for pip dependencies or GitHub Actions logs. Therefore container, PostgreSQL, external actionlint/Gitleaks, static-type, security scanner, Python 3.12 matrix and hosted workflow results **were not validated here**.

## Defects or brittle behavior fixed

1. Added an explicit CI preflight plus a local pre-commit check to catch missing jobs, accidental loss of triggers, an incomplete required aggregator, or a release no longer depending on CI.
2. Fixed Compose error handling: before the change, if `.local/compose.env` did not exist because preparation failed, unconditional diagnostics and cleanup commands would fail again, obscuring the original failure. Both now test for the generated file. Logs cover PostgreSQL and all app services, and diagnostic failures do not replace the original job outcome.
3. Added a regression test verifying that CI workflows retain the GitHub-specific `on` trigger and the CI preflight passes on the delivered repository.

## How to find the remaining live failure

Open **Actions → CI → failed run → first failing job → first red step**. Export that step's log. Use the actual error rather than changing a test or weakening coverage. Common sources that still require logs include:

- `quality`: pre-commit formatting/typecheck, actionlint or Go tool bootstrap;
- `tests`: dependency resolution differences between Python 3.12 and 3.13;
- `postgres`: service startup, migration failures or SQL concurrency;
- `package`: wheel build or installed-package smoke;
- `container`: Docker build, setup failures or Compose readiness;
- `security`: actual pip-audit advisories, Bandit findings or Gitleaks matches.

Do not disable required jobs, lower the 85% coverage threshold, bypass vulnerability results, or remove secret scanning to obtain a green check.

## Commands

```sh
python scripts/ci_preflight.py
python scripts/check_repo.py
python -m pre_commit run --all-files
python -m pytest -m 'not integration and not live' --cov=cpatreaper --cov-fail-under=85
```

After uploading the changed repository, rerun the hosted CI matrix and verify **CI / required**. The preflight does not replace actionlint, PostgreSQL, Docker or GitHub-hosted verification.
