# Changelog

## Release evidence path

```mermaid
flowchart LR
    Change[Reviewed change] --> Tests[Tests and docs]
    Tests --> CI[Required CI]
    CI --> Approvals[Release gate approvals]
    Approvals --> Tag[Signed and audited release]
```


## 0.3.0 - Unified PATReaper name (2026-12-18)

- Rename Python distribution, import package, four installed commands, Docker runtime, environment variables, runtime paths, monitoring namespace and webhook headers consistently to `patreaper`.
- Update CI, infrastructure samples, code, tests, documentation and operator handoff commands.
- Correct external metrics parsing so the renamed prefix cannot create false unhealthy results.
- Add a Docker/PAT-free testing guide and controlled deployment/approval migration guide.
- Preserve prior test evidence byte-for-byte; it is historical and not proof of tests for this rename.
- This is a breaking integration/identity change; re-sign new approvals and validate monitoring, receivers and existing DB configuration before production rollout.

## Unreleased — source reliability and security review (2026-12-11)

- Prevent re-dispatch of previously `dispatching`, `uncertain` or `verification_pending` GitHub mutation requests; preserve journal and require verified absence before closing an action. Add regression tests.
- Prevent separate Cyber/Platform signature identities from reusing the same human subject under different case or whitespace, including requester aliases.
- Extend weekly dependency scanning to include the optional AWS audit bridge.
- Refresh developer-facing public documentation, add threat modeling and recovery guidance, and propose a staged first-class product roadmap. No production operations or approval records are claimed.

## Unreleased — documentation and opt-in token-type governance

- Added a documentation index, Windows/PowerShell instructions, configuration guide, token-type matrix, policy decision guide, API reference, and incident runbook. Expanded existing guides with Mermaid architecture, approval, CI, and incident diagrams.
- Retained **classic PAT** as the default managed type. Added optional **fine-grained PAT** organization-access inventory and targeted revocation for the Cloud App adapter; GHES fine-grained remains unsupported and is rejected.
- Isolated exception matching, credential identity, repository-selection permissions, protection lists, and target fingerprints by credential type. Kept baseline cleanup classic-only, dry-run default, and independent release gates intact.
- Added Alembic revision `0002` to persist type-aware compromise findings and backfill previous findings as classic. Added mock-based tests and documentation completeness checks. **No production validation or deployment is implied by these changes.**

## 0.2.0 - December 5, 2026

Installable Python application and private-repository publication helper; Cloud SAML App adapter, explicit GHES administrative adapter and offline simulator; dual-signed policies and baseline plans; bounded verified enforcement; PostgreSQL/Alembic schema and durable worker; OIDC control API and authenticated event receivers; transactional webhook/Splunk notification delivery; readiness/metrics; local hooks and pinned-action CI/release workflows; offline/contract and PostgreSQL integration tests; installation, acceptance and incident documentation.

This release does not assert a completed remote publication, real App installation, live tenant cleanup or production acceptance. See the validation evidence for actual executed checks.

## Unreleased - Cyber Risk-808 go-live engineering controls (2026-12-10)

- Add production 12-hour UTC schedule requirement, heartbeat and independent missed/stuck/overdue scan metrics.
- Add conservative, opt-in GitHub S3 audit classifier/HEC bridge and Splunk searches; fine-grained creation is not mislabeled classic.
- Add 90-day rotation-obligation registry with PostgreSQL migration, notices, and independent Cyber review.
- Add seven condition-specific signed go-live evidence gates, external hosting/vault/change/CAPA/scope runbooks, and expanded regression suite.
- No production deployment, real GitHub revocation or external evidence signoff is claimed.

## Unreleased - Automated operator handoff and resilient Cyber ingestion (2026-12-10)

- Add a `patreaper-operator` CLI for private BLOCKED evidence packets, local configuration and database preflight, externally restricted metrics probes, sanitized runtime observations and explicitly ticketed synthetic Splunk/pager drills.
- Add optional `patreaper-audit-sqs` with AWS workload identity, S3 bucket/prefix allowlisting, bounded gzip/JSON parsing, Splunk HEC batching, at-least-once delivery and acknowledgement only after all HEC requests succeed; no native classic PAT event guarantee is implied.
- Add separately deployed and reviewed AWS worker/role guidance, optional AWS dependency scanning, external monitoring and Alertmanager templates, independent paging and operator handoff runbooks. Protect read-only defaults, signing gates and classic-only default governance.
- Add offline contract tests and installed CLI smoke checks. Production deployment, Akeyless provenance, actual Splunk event delivery and independent approvals remain **unverified and required**.
