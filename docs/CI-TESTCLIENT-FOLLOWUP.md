# CI follow-up: Starlette TestClient compatibility (December 7, 2026)

## Test collection failure chain

```mermaid
flowchart LR
    Install[New Starlette] --> Client[FastAPI TestClient import]
    Client --> Missing[Missing httpx2]
    Missing --> Warning[Deprecation warning]
    Warning --> Stop[Warnings-as-errors abort collection]
    Fix[Add compatible httpx2 chain] --> Check[Early smoke and pip check]
    Check --> Tests[Pytest collection succeeds]
```


## Evidence from GitHub Actions
Run 47939390574 on testbranch: quality, package, container, and security succeeded.
The Python 3.12/3.13 unit jobs and PostgreSQL job failed while **collecting**
`tests/test_notifications_api.py`; no tests from that module executed.
The `required` aggregation failed correctly because upstream jobs failed.

## Root cause
`fastapi.testclient.TestClient` re-exports Starlette's client. Starlette 1.10
tries to import `httpx2` and falls back to `httpx`, emitting a deprecation warning.
`filterwarnings = ["error", ...]` deliberately makes that warning fatal.
The preceding security update installed Starlette 1.10.0 without adding its
new test-only HTTP client to dev dependencies. This was a compatibility
validation gap in the prior patch, not a PostgreSQL outage.

## Changes
- Declare `httpx2>=2.18.1,<3` in `pyproject.toml` **dev extra only**.
- Add exact CI constraints: `httpx2==2.18.1`, `httpcore2==2.18.1`, `truststore==0.10.5`.
- Update runtime+constraint `idna` from `3.17` to `3.21` because `httpx2 2.18.1` requires `idna>=3.18`.
- Preserve production `httpx` and `httpcore` dependencies: no untested production HTTP-client migration.
- Verify `pip check` and a real FastAPI TestClient request with `-W error` in all three relevant jobs before pytest.
- Add static regression tests for dev dependency declarations, transitive pins, and CI wiring.

## Why tests failed despite `-m` selection
Pytest collects test modules before selecting items by marker. Therefore a
module-import error in a unit-test file also aborts the integration test job.
The `required` aggregator is doing its job; do not weaken that check.

## Verification and remaining limits
The previous patch's security job, package build, container and workflow
lint jobs passed *on the real GitHub Actions run*. The new `httpx2`
dependency chain is verified against published PyPI metadata but could not
be installed in the local patch-building environment (external package
index unavailable). Both Python versions and PostgreSQL require new hosted
CI results. Do not report green CI before those pass.

## Required hosted acceptance
1. `quality`, `tests (3.12)`, `tests (3.13)`, `postgres`, `package`,
   `container`, `security`, and `required` all succeed on the PR.
2. `python -W error scripts/check_testclient.py` runs in each dev-backed CI job.
3. `python -m pip check` succeeds in fresh environments.
4. The security job's pip-audit reports no known vulnerabilities in the
   pinned runtime and PostgreSQL requirements (subject to new advisories).
5. Keep warnings-as-errors and `--cov-fail-under=85` enabled.

## References
- https://www.starlette.io/testclient/
- https://pypi.org/pypi/httpx2/2.18.1/json
- https://pypi.org/project/idna/

## Guard against repeating this regression

A package upgrade needs a **fresh isolated installation** test as well as a source-level test. The TestClient smoke step intentionally runs before pytest collection in Python 3.12, Python 3.13 and PostgreSQL jobs. Do not suppress Starlette warnings or remove the required aggregator as a shortcut.
