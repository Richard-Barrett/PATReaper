# PATReaper 0.3.0 naming and controlled upgrade

PATReaper now uses a **single product name** in the Python package, executable,
Docker image, runtime account, monitoring metrics, signed document kinds, API
request headers, configuration paths, and automation workflows.

This is a **breaking deployment/API rename**, not a database schema migration.
Treat it as a separately reviewed change when an earlier environment exists.

```mermaid
flowchart TD
    Snapshot[Preserve current evidence and backups] --> Review[Approve new runtime identifiers]
    Review --> Integrations[Update secrets, API, metrics and webhooks]
    Integrations --> Sign[Create and independently sign current records]
    Sign --> DryRun[Run sandbox dry-run and incident drills]
    DryRun --> Gate[Cyber and Platform approve production cutover]
```

## New identifiers

| Surface | New identifier |
| --- | --- |
| Python project on PyPI / wheel | `patreaper` |
| Python imports and `python -m` | `patreaper` / `python -m patreaper.cli` |
| Main command | `patreaper` |
| Operator command | `patreaper-operator` |
| Audit ingestion commands | `patreaper-audit-sqs`, `patreaper-audit-bridge` |
| Runtime configuration variable | `PATREAPER_CONFIG` |
| Runtime database secret variable | `PATREAPER_DATABASE_URL_FILE` |
| Docker lab image | `patreaper:local` |
| Default managed config directory | `/etc/patreaper` |
| Default managed secrets directory | `/run/secrets/patreaper` |
| Signed document kinds | `patreaper-policy`, `patreaper-release`, `patreaper-cyber-risk-808` |
| Signed webhook headers | `X-PATReaper-Timestamp`, `X-PATReaper-Signature`, `X-PATReaper-Event-ID` |
| Metrics / external monitoring prefix | `patreaper_` |
| Example API audience | `patreaper` |
| GitHub Actions enterprise test secrets | `PATREAPER_TEST_*` |

## Controlled replacement for existing deployments

1. **Inventory consumers and preserve evidence.** Record the previous image
digest, runtime configuration, database backup, signing trust configuration,
signed policies/release records, monitoring alerts, Splunk searches and webhook
receivers. Freeze enforcement for the controlled change.
2. **Change every integration atomically.** Update image references, Docker
secrets mounts, service account, environment variable names, user-agent and
receiver header contracts, OIDC audience, metric scrape/alert queries and CI
secret names. Restarting only the worker while the receiver still expects old
headers can silently break notifications. Verify signed webhook delivery.
3. **Do not edit existing signatures.** Signed document `kind` values change;
recreate and independently re-sign policy, release, and Cyber evidence from
approved current content. Do not fabricate approvals or change old evidence.
4. **Preserve the original database and audit chain.** Package naming does not
rename PostgreSQL roles or databases. A new deployment may reuse the approved
existing connection URL if it points to the same target and migrations are
reviewed; otherwise provision a new target-bound database. Do not delete
persistent volumes or rewrite audit hashes to relabel historical events.
5. **Dry run, verify and approve.** Start with `mutations_enabled: false`, run
`patreaper target`, `patreaper status`, and a reviewed dry-run in the approved
sandbox. Validate exact coverage, alerts, signer independence and recovery;
obtain fresh external signoff before enabling production enforcement.

The three Alembic migrations `0001`, `0002` and `0003` keep their revision IDs.
Do not add a database migration merely to rename an import or CLI. Production
rollout still requires a staged database backup/restore and real integration
checks. Upgrades from an older schema must reach Alembic `head`.

## New offline demo inside Docker

```sh
LAB="/tmp/patreaper-demo-$(date +%s)-$$"
patreaper demo-init --directory "$LAB"
export PATREAPER_CONFIG="$LAB/config.json"
patreaper scan
patreaper status
```

See [Docker testing without a PAT](DOCKER-TESTING.md).

## Historical test artifacts

The files under `evidence/` are **unchanged historical records** from the
previous packaging and command layout. Their embedded paths and build outputs
are snapshots, not current instructions. Do not rewrite measured evidence to
claim tests ran against the new version. Regenerate release evidence with the
current CLI through CI before distribution.
