# Changelog

## Release evidence path

```mermaid
flowchart LR
    Change[Reviewed change] --> Tests[Tests and docs]
    Tests --> CI[Required CI]
    CI --> Approvals[Release gate approvals]
    Approvals --> Tag[Signed and audited release]
```


## Unreleased — documentation and opt-in token-type governance

- Added a documentation index, Windows/PowerShell instructions, configuration guide, token-type matrix, policy decision guide, API reference, and incident runbook. Expanded existing guides with Mermaid architecture, approval, CI, and incident diagrams.
- Retained **classic PAT** as the default managed type. Added optional **fine-grained PAT** organization-access inventory and targeted revocation for the Cloud App adapter; GHES fine-grained remains unsupported and is rejected.
- Isolated exception matching, credential identity, repository-selection permissions, protection lists, and target fingerprints by credential type. Kept baseline cleanup classic-only, dry-run default, and independent release gates intact.
- Added Alembic revision `0002` to persist type-aware compromise findings and backfill previous findings as classic. Added mock-based tests and documentation completeness checks. **No production validation or deployment is implied by these changes.**

## 0.2.0 - December 5, 2026

Installable Python application and private-repository publication helper; Cloud SAML App adapter, explicit GHES administrative adapter and offline simulator; dual-signed policies and baseline plans; bounded verified enforcement; PostgreSQL/Alembic schema and durable worker; OIDC control API and authenticated event receivers; transactional webhook/Splunk notification delivery; readiness/metrics; local hooks and pinned-action CI/release workflows; offline/contract and PostgreSQL integration tests; installation, acceptance and incident documentation.

This release does not assert a completed remote publication, real App installation, live tenant cleanup or production acceptance. See the validation evidence for actual executed checks.
