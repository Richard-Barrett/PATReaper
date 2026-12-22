[![CI](https://github.com/Richard-Barrett/PATReaper/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Richard-Barrett/PATReaper/actions/workflows/ci.yml)
[![Overall security](https://github.com/Richard-Barrett/PATReaper/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/Richard-Barrett/PATReaper/actions/workflows/security.yml)
[![Docker security](https://github.com/Richard-Barrett/PATReaper/actions/workflows/docker-security.yml/badge.svg?branch=main)](https://github.com/Richard-Barrett/PATReaper/actions/workflows/docker-security.yml)
[![Trivy security](https://github.com/Richard-Barrett/PATReaper/actions/workflows/trivy.yml/badge.svg?branch=main)](https://github.com/Richard-Barrett/PATReaper/actions/workflows/trivy.yml)
[![GitHub App readiness](https://github.com/Richard-Barrett/PATReaper/actions/workflows/app-readiness.yml/badge.svg?branch=main)](https://github.com/Richard-Barrett/PATReaper/actions/workflows/app-readiness.yml)
[![Release preflight](https://github.com/Richard-Barrett/PATReaper/actions/workflows/release-preflight.yml/badge.svg?branch=main)](https://github.com/Richard-Barrett/PATReaper/actions/workflows/release-preflight.yml)

[![App installation: not verified](https://img.shields.io/badge/GitHub_App-installation_unverified-orange)](docs/GITHUB-APP-READINESS.md)
[![Production go-live: blocked](https://img.shields.io/badge/production_go--live-not_verified-lightgrey)](docs/CYBER-RISK-808.md)

> Workflow badges reflect GitHub Actions results for `main`, **not** evidence of real
> enterprise connectivity or authorization to revoke credentials. The protected live probe and
> a tagged release are intentionally separate. See [workflow status](docs/WORKFLOW-STATUS.md).


# PATReaper

**GitHub credential governance • policy-first • evidence-driven • dry-run by default**

| Get started | Operate safely | Understand scope | Plan next steps |
| :--- | :--- | :--- | :--- |
| [Docker testing without a PAT](docs/DOCKER-TESTING.md), [Quickstart](docs/QUICKSTART-POWERSHELL.md) | [Operations](docs/OPERATIONS.md) | [Token coverage](docs/TOKEN-TYPES.md) | [Product roadmap](docs/PRODUCT-ROADMAP.md) |
| [GitHub App setup](docs/GITHUB-APP-READINESS.md), [Installation](docs/INSTALL.md) | [Incident runbook](docs/INCIDENT-RESPONSE.md) | [Known limitations](docs/LIMITATIONS.md) | [Security review](docs/SECURITY-REVIEW-2026-12-11.md) |

> **Operational status:** Repository and hosted CI exist; neither a passing CI badge nor a signed example is evidence of production approval. Destructive enforcement is disabled by default. Some GitHub Cloud actions remove **organization access only**, not the PAT globally.

## How PATReaper works

```mermaid
flowchart LR
    GitHub[GitHub inventory] --> Types{Selected types}
    Types -->|Classic default| Classic[Classic PAT observations]
    Types -->|Opt-in| FG[Fine-grained PAT org access]
    Classic --> Policy[Signed exception evaluation]
    FG --> Policy
    Policy --> Journal[Durable intent and review gates]
    Journal --> Verify[Targeted action and verification]
    Verify --> Notify[Audit, Splunk and notifications]
```

**Version 0.3.0 - unified `patreaper` CLI and Python package; dry-run by default.** Classic PAT governance is the default. Cloud fine-grained PAT organization-access governance is **opt-in** and requires separate approval; see [token types](docs/TOKEN-TYPES.md).

PATReaper inventories configured personal access token (PAT) access (classic by default), compares immutable owner/token identities with independently signed Cyber and Platform exceptions, and removes unauthorized access using the supported GitHub API. A durable worker verifies outcomes and sends audit/notification events. The control API provides OIDC-authenticated operations; it is not a self-service token issuer.

**Deployment boundary.** The public source repository and hosted CI are active. No production GitHub App installation, managed deployment, live revocation, on-call integration, or external risk acceptance is independently proven by source code. See [validation evidence](evidence/TEST-REPORT.md), the [security review](docs/SECURITY-REVIEW-2026-12-11.md), and [scope limitations](docs/LIMITATIONS.md).

## What is actually supported?

| Mode | Authentication | Inventory and action | Boundary |
| --- | --- | --- | --- |
| `demo` | Disposable local identities | Offline fixture and simulated removal | Safe for first use; makes no GitHub requests |
| `cloud_saml` | GitHub App JWT and per-organization installation token | List SAML credential authorizations; remove an unauthorized classic token's organization authorization | Removes that organization's SSO access, **not the global PAT**. Not a complete enterprise-only/non-SSO token inventory |
| `ghes` | Explicit site-admin classic PAT | GHES `/admin/tokens` inventory and individual token deletion | The documented site-admin APIs do **not** accept GitHub App credentials; needs a separately approved administrative credential |
| `cloud_saml` + `token_types: ["fine_grained"]` or both | GitHub App installation token | Inventory approved fine-grained PAT organization access; optionally revoke one org grant | Explicit opt-in; not global PAT deletion; not implemented for GHES |

The classic-only baseline remains restricted to classic PATs even when opt-in fine-grained governance is configured. Enabling fine-grained scope changes the target fingerprint; do not reuse the old policy or database. The enterprise-wide asynchronous EMU destruction API is deliberately **not enabled**: this release has no proven complete EMU discovery/completion adapter. Installing an App does not remove GitHub platform limitations. Confirm your deployed version/account model using `doctor` in a sandbox. Primary references are in [SOURCES](docs/SOURCES.md).

## December 10, 2026 Cyber Risk-808 remediation status

The December 10 source screenshot records **six go-live conditions not fully met** despite risk acceptance on December 9: 12-hour scheduled cleanup/stop alerts, classic PAT creation alerts in Splunk, backup operational ownership, a written no-alternative/approved-vault statement, SAE/change requests, and 90-day rotation CAPA. The assessment inventory scope question is also unresolved. **Source code is not proof those external conditions passed.**

This branch adds UTC 12-hour production scheduling, independent heartbeat/missed-cycle metrics, a conservative opt-in S3-audit-to-Splunk bridge, rotation evidence tracking, seven specifically signed Cyber Risk-808 gates, and expanded deployment/operational documentation. Production mutation remains **disabled by default**. No enterprise host, Akeyless tenant, Splunk tenant, SAE change, on-call acknowledgement or real credential was accessed in the authoring environment.

Start with [Cyber Risk-808 status and acceptance mapping](docs/CYBER-RISK-808.md), [12-hour deployment](docs/DEPLOYMENT-12H.md), [GitHub audit → Splunk](docs/GITHUB-AUDIT-SPLUNK.md), [90-day rotation CAPA](docs/CAPA-ROTATION-90D.md), [signed go-live evidence](docs/GO-LIVE-EVIDENCE.md), and [change request package](docs/CHANGE-REQUEST-PACKAGE.md).

## Documentation and workflows

Start with the [documentation index](docs/INDEX.md). Core guides cover [configuration](docs/CONFIGURATION.md), [PAT-type selection](docs/TOKEN-TYPES.md), [policy decisions](docs/POLICY-DECISIONS.md), [the API](docs/API-REFERENCE.md), [incident response](docs/INCIDENT-RESPONSE.md), and a [Windows PowerShell Git walkthrough](docs/QUICKSTART-POWERSHELL.md). Each guide includes a Mermaid diagram that renders on GitHub. Historical test evidence is not an acceptance decision.

## GitHub App onboarding (no personal access token required)

Generate the minimum required GitHub App permissions before requesting access:

```bash
patreaper app-permissions --token-types classic
patreaper app-permissions --token-types both --enforcement
```

Once an authorized administrator registers and installs the App and delivers its **private key
through approved secret storage**, check the configured identity locally, then perform an
explicit read-only GitHub probe:

```bash
patreaper --config /etc/patreaper/config.json app-check
patreaper --config /etc/patreaper/config.json app-check --live
```

The live check only sends `GET /app` and `GET /app/installations/{id}` using a JWT; it neither
mints an installation token nor changes GitHub. **It does not prove all PATs can be discovered
or globally revoked.** Follow [App setup](docs/GITHUB-APP-READINESS.md) and
[operator runbooks](docs/HANDOFF-RECIPES.md). Automated CI App checks need **no secrets**;
real enterprise proof requires explicit protected-environment configuration.

## Start with the offline laboratory

Python 3.12 or 3.13 on Linux/macOS; use WSL2 or the Linux container on Windows. From the repository root:

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -c constraints.txt -e '.[dev,postgres]'
python -m pre_commit install --install-hooks

patreaper demo-init --directory .local
patreaper --config .local/config.json scan
python -m pytest -m 'not integration and not live' --cov=patreaper
python scripts/smoke.py
```

The lab creates a new directory with disposable keys, a signed policy, two synthetic tokens and a SQLite database. One token is approved and one is not. The scan above records a decision but performs **zero revocations**. `demo-init` refuses to overwrite an existing directory. Lab approvals expire after one day; create a fresh lab or explicitly renew/re-sign its policy.

Run the API and worker in separate terminals with the environment activated:

```sh
export PATREAPER_CONFIG=.local/config.json
python -m uvicorn patreaper.api:create_app --factory --host 127.0.0.1 --port 8080 --no-access-log
# Separate terminal:
patreaper --config .local/config.json worker
```

Open `http://127.0.0.1:8080` for the operational landing page. The authenticated API exposes status, runs, jobs, actions, policy import, baseline submission and pause controls. The lab API key is in `.local/api-key`; never use it as a production identity. Example status request without printing the secret:

```sh
python - <<'PY'
from pathlib import Path
import httpx
key = Path('.local/api-key').read_text().strip()
response = httpx.get('http://127.0.0.1:8080/v1/status', headers={'Authorization': 'Bearer ' + key})
response.raise_for_status()
print(response.json())
PY
```

A successful dry run can make `ready` true, but **only a successful enabled enforcement run can make `enforcement_healthy` true**. Monitor the latter for a production enforcement control.

## Containerized PostgreSQL laboratory

Docker Engine with Compose v2 is required. This stack is offline simulation, not a connection to your enterprise:

```sh
python scripts/prepare_compose.py
docker compose --env-file .local/compose.env up --build -d
python scripts/compose_smoke.py
docker compose --env-file .local/compose.env logs -f api worker
```

The stack includes PostgreSQL, an Alembic migration job, signed policy import, API and worker. Only the API is published, on localhost. Lab secrets are generated locally, excluded from Git, and mounted into containers. The image runs as a nonroot user. Do not mount both approvers' private keys into a real deployment; their colocation is for this disposable demonstration only.

`docker compose --env-file .local/compose.env down` retains the database volume. Add `-v` only to intentionally destroy disposable lab data. After restoring or recreating a lab, ensure policy/configuration and database target agree.

## Register and install on GitHub Enterprise

Follow [INSTALL](docs/INSTALL.md) for the exact registration, permission and runtime steps. In brief: register a private App, install it into the explicitly approved organizations, put its private key in approved secret storage, configure each installation ID, migrate PostgreSQL, import the dual-signed policy, and start with `doctor` plus read-only scans.

- Classic Cloud SAML inventory requires Organization **Administration: read**; removing SAML authorizations requires **Administration: write**. Optional fine-grained governance needs Organization **Personal access tokens: read/write** and a separately approved App installation permission change.
- No repository contents, package, workflow or SCIM permission is needed by the Cloud SAML adapter.
- Optional installation lifecycle webhook: `/hooks/github`; use a strong separately stored webhook secret.
- GHES administrative cleanup is a separate credential-dependent adapter, not an App-only capability.
- Production API access uses RS256 OIDC JWTs with issuer/audience/time validation and `viewer`, `operator`, or `cyber` roles.

Use `config/cloud.example.json` or `config/ghes.example.json`. Examples contain placeholders, **not approvals or real credentials**. Set `mutations_enabled` only after the documented acceptance process. `deployment: production` rejects development authentication/SQLite and requires signed release evidence before mutation.

## Enforcement, initial reset and approvals

The engine stores normalized credential metadata, not token values. A missing or invalid policy is an error, not an empty allowlist. Expiration, scopes, purpose, target and immutable identity are checked. Unknown metadata and protected credentials produce visible **holds**, never silent compliance.

Routine enforcement is bounded by absolute count and percentage limits. The initial baseline is a separate exact-inventory plan signed independently by Cyber and Platform, bound to target, installations, protections and policy version. Approved ordinary tokens are included in baseline cleanup; protected service credentials remain holds requiring a coordinated cutover. A Cloud baseline still only removes the authorizations the adapter can see.

The worker persists intent before calling GitHub, never blindly retries a mutation after an uncertain response, and verifies absence through a fresh inventory. A restart requeues routine jobs; an interrupted baseline requires a fresh plan and approval. Revocation is not reversible: recovery means approved replacement credentials, not restoring a database backup to resurrect a token.

See [OPERATIONS](docs/OPERATIONS.md) for policy signing, baseline execution, pause controls, notification delivery and incident response.

## Pre-commit and continuous integration

Both **pre-commit** and **pre-push** hooks are included. Pre-commit checks repository safety and Ruff correctness; pre-push adds core type checking, branch-coverage tests and Bandit. Local hooks are useful but bypassable; required server-side checks must also be configured.

| Workflow | Purpose |
| --- | --- |
| `ci.yml` | Pre-commit, core mypy, actionlint, Python 3.12/3.13 tests, 85% branch-inclusive coverage, required real PostgreSQL integration, wheel/HTTP smoke, Docker/Compose smoke, dependency audit, Bandit and full-history Gitleaks |
| `security.yml` | Weekly dependency/source review and optional CodeQL with appropriate entitlement |
| `enterprise-smoke.yml` | Manually approved, protected-environment **read-only** real-enterprise probe; no automatic revocation |
| `release.yml` | Re-run complete CI for a matching tag on main; protected release environment; Python distributions, GHCR image, SBOM/provenance and a draft release |

External Actions are pinned to verified full commit SHAs. Pull requests use read-only permissions, do not use `pull_request_target`, and do not receive enterprise secrets. Releases require an administrator to configure environment protection. GHES runner, registry and artifact differences are explicit in [CI-CD](docs/CI-CD.md); uploading artifacts v4 and GHCR publishing are not silently advertised as GHES-native.

## Operational handoff automation (Cyber Risk-808)

The `patreaper-operator` command generates a **private, prefilled BLOCKED handoff kit**
for SPE, Cyber, IAM, SAE, and the program owner. It never marks controls approved and
never calls GitHub. Review [the guided handoff](docs/HANDOFF-RECIPES.md),
[external readiness](docs/EXTERNAL-READINESS.md) and [S3/SQS ingestion](docs/S3-SQS-OPERATIONS.md).

```sh
# Create in a private location OUTSIDE the source checkout:
patreaper-operator prepare --output /secure/operator/handoff-2026-12-10 --config /etc/patreaper/config.json
# Show local blockers with no GitHub mutation:
patreaper-operator check --config /etc/patreaper/config.json --database
# If a remote HTTPS metrics path is approved and restricted:
patreaper-operator probe --url https://approved-internal-monitor.example.invalid/metrics
# AWS bridge is optional; by default it does not send to Splunk or ack SQS:
patreaper-audit-sqs --help
```

An AWS-capable audit worker may be installed using the optional `[aws]` extra; keep
it separate from PATReaper's GitHub secrets and install only on the approved Cyber
execution platform. SQS acknowledgement occurs only after full Splunk batch acceptance;
retries require Cyber-side event deduplication. See the deployment override and the
independent monitoring examples under `deploy/`.
