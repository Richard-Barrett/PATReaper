# CI dependency/security repair — December 7, 2026

## Dependency patch review

```mermaid
flowchart LR
    Advisory[Security advisories] --> Metadata[Published package constraints]
    Metadata --> Lock[Runtime and dev constraints]
    Lock --> Install[Fresh environment installation]
    Install --> Tests[Unit and integration]
    Tests --> Audit[Security audit]
    Audit --> Required[Required CI status]
```


## Corrected
- AnyIO >=4.14.2 repairs the pytest 9.2 plugin import warning under `filterwarnings=error`. The runtime pin uses 4.16.0.
- The release note formatter avoids shellcheck SC2016.
- Updated six vulnerable packages and aligned the project version ranges, runtime pins and constraints.
- Upgraded FastAPI because older releases are incompatible with fixed Starlette 1.x.
- Added an offline dependency consistency contract and `pip check` to security scanning.

## Dependency source of truth
- `pyproject.toml`: allowed direct dependencies and dev extras.
- `requirements-runtime.txt`: pinned full runtime resolution.
- `requirements-postgres.txt`: full runtime plus PostgreSQL driver.
- `constraints.txt`: pins used to install CI/dev extras.
- The Python 3.12 and 3.13 jobs must resolve fresh environments and pass `pip check` and pip-audit before merging.
- Do not relax warnings, skip audits or use `--ignore-vuln` to make CI green.

## Validation limitation
Package downloads and hosted CI were unavailable in the patch-building environment. Offline syntax, original-stack tests, and pin consistency were checked; real resolution against PyPI, the patched dependency stack, PostgreSQL, Docker, and the security audit **must be verified on the PR** before merging.

## PowerShell update
Apply the corrected archive over the clone, staging the changed files only. See the accompanying instructions in the final reply.

## Continuing dependency maintenance

Do not interpret a zero-vulnerability audit as proof of future safety. Keep `pyproject.toml`, `requirements-runtime.txt`, and `constraints.txt` synchronized, audit installed transitive dependencies and rerun both Python matrix jobs, PostgreSQL, wheel and container smoke checks after any major framework update. See [CI troubleshooting](CI-TROUBLESHOOTING.md).
