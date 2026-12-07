# Actual validation report - CPATReaper 0.2.0

Date: December 5, 2026. Python: 3.13.5. These are measured local results, not a claim of hosted CI or production certification.

| Check | Result |
| --- | --- |
| Automated suite | **156 passed, 5 skipped, 0 failed, 0 errors** |
| Combined line/branch coverage | **91.19%**, configured minimum 85% |
| Statement coverage | 93.39% (1414 / 1514) |
| Branch coverage | 83.78% (377 / 450) |
| SQLite/Alembic initial migration | Executed repeatedly through tests and installed-package smoke |
| Real HTTP/API/CLI offline smoke | Passed: uvicorn process, authentication, queued scan, worker and dry-run semantics |
| Python wheel build | Passed, using installed build tools with no dependency downloads |
| Installed wheel smoke | Passed from an external working directory, importing the installed wheel, not the source tree |
| Dependency isolation of wheel smoke | Existing system runtime dependencies shared into a separate virtual environment; not an online clean dependency-resolution test |
| Python source compilation | Passed during packaging validation |
| Repository safety contracts | Passed during packaging validation |
| PostgreSQL integration | Five tests defined but skipped locally because no PostgreSQL service/driver was available; CI explicitly requires them |
| Python 3.12 execution | Configured in CI; not executed locally |
| Pre-commit/Ruff/mypy/actionlint | Configured in hooks/CI, **not executed here** because tools were unavailable and package network access failed |
| Bandit/pip-audit/Gitleaks/CodeQL | Configured, **not executed here**; no security-scan pass is claimed |
| Docker/Compose | Definitions and smoke jobs provided; no local Docker engine, so not executed here |
| Hosted GitHub Actions | Not run; there is no newly published remote repository in this session |
| Live GitHub/GHES or actual revocation | Not performed; test providers are synthetic |
| Akeyless, Splunk indexing, Wiz and recipient delivery | No real integration acceptance performed |

## What tests exercise

Identity and token-specific policy decisions; owner-wide limits; scope/expiration/90-day bounds; immutable target binding; independent approval signatures and tampering; baseline exact-plan approvals; dry-run and production gates; pagination/origin checks; GitHub App JWT/token renewal; Cloud authorization IDs versus PAT IDs; GHES classic classification; incomplete inventory; bounded rate handling; uncertain writes and observation-based recovery; protected credentials; durable job recovery; webhook signatures and replay; OIDC issuer/audience/role failures; API payload limits and sanitized exceptions; notification HMAC, retries and dead letters; Splunk response semantics; CLI and workflow safety contracts.

Raw reports: `junit.xml`, `coverage.json`, `test-output.txt`, `wheel-build.txt`, `wheel-install.txt`, `installed-smoke.txt`. External integration tests and security/hosted checks must run in the published repository before deployment approval. An 85% coverage threshold is not proof of security or complete behavior.

## Release status

**Controlled sandbox evaluation only; no production acceptance claimed.** The signed release register still contains 30 unverified gates. No actual cleanup of approximately 1,700 tokens occurred, no live App was registered/installed, and no GitHub repository was created remotely. The source is a working installable implementation with explicit scope limits, not a completed Lilly compensating-control attestation.
