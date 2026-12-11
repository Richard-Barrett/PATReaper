# External readiness probes and independent failure detection

## End-to-end monitoring plan

```mermaid
flowchart TD
    Worker[PATReaper worker] --> Database[PostgreSQL status and heartbeat]
    Database --> Metrics[Internal restricted metrics endpoint]
    Metrics --> External[Independently hosted Prometheus]
    External --> Rules[Independent alert evaluation]
    Rules --> Pager[Approved paging relay]
    Pager --> Primary[Primary SPE responder]
    Primary -->|No acknowledgement| Secondary[Secondary SPE responder]
    Secondary --> Cyber[Cyber incident evidence]
```

**Implemented:** `/healthz`, `/readyz`, `/metrics`, worker heartbeat, stale-schedule,
long-running-job, delivery backlog and rotation counters. The application cannot
prove an independent pager is configured or someone acknowledged an alarm.

## Read-only verification commands

The operator checker does not send a single request to GitHub and never attempts
revocation. It only validates local configuration, presence of referenced files,
release evidence completeness and configured Cyber/Platform cryptographic signatures,
and optionally PostgreSQL state. It does **not** authenticate Akeyless provenance,
prove human acknowledgement, or determine whether linked evidence is genuine;
the production mutation path repeats the signed release checks.

```bash
# After the approved runtime and config exist:
cpatreaper-operator check --config /etc/cpatreaper/config.json
cpatreaper-operator check --config /etc/cpatreaper/config.json --database
# Require actual, currently healthy enforcement only AFTER authorized cutover:
cpatreaper-operator check --config /etc/cpatreaper/config.json --database --require-enforcement
```

The checker returns code 2 for unsatisfied prerequisites and includes a non-secret
`failed_checks` list. Its `ready_for_external_review` state **does not** mean the
six screenshot conditions are satisfied. Code 0 means only the checks attempted
completed successfully.

To confirm that a remote monitor can fetch real metrics, use a restricted TLS
endpoint backed by the service:

```bash
cpatreaper-operator probe --url https://approved-internal-monitor.example.invalid/metrics \
  --ca-bundle /etc/ssl/certs/approved-ca.pem
# AFTER actual go-live, add --expect-enforcement
```

The probe rejects plaintext HTTP, redirects and missing/stale worker or schedule
metrics. It uses a five-second timeout, never accepts caller-supplied bearer tokens,
and returns failure for any missing required metric. Use it in a **separate,
approved monitor**, not as the only health checker running beside PATReaper.

## Monitoring infrastructure

- `deploy/prometheus-scrape.example.yaml`: source-only scrape template for an
  **external** Prometheus instance using TLS and controlled network access.
- `deploy/prometheus-alerts.yaml`: critical rules for absent metrics, stale worker,
  missed 12-hour schedule, enforcement failure, unresolved revocations, notification
  dead letters and overdue rotations.
- `deploy/alertmanager.example.yaml`: placeholder receiver. Configure an approved
  internal paged relay and a backup escalation route; do not deploy as-is.
- Always test worker termination, node termination, lost database connectivity,
  GitHub 401/403/rate limiting, delayed Splunk ingress, Splunk outage and
  lost notification delivery. Retain independently generated incident IDs.

## Why 12-hour scheduling alone is insufficient

The 12-hour interval is a **policy requirement**, not a guarantee of access
revocation latency. A worker may crash between scheduled scans. Monitor a short
heartbeat interval independently and alert on missing successful cycles only once
an approved grace period expires. Capture actual detection-to-remediation latency
and residual classic-token exposure for Cyber review.

## Evidence checklist

| Probe | Observable outcome | Record required |
| --- | --- | --- |
| Two normal scans | Distinct job IDs exactly 12 hours apart, verified results | Signed log/metric references |
| Worker killed | External page within approved alerting objective | Pager receipt and acknowledgement |
| Secondary escalation | Backup responder takes incident | Incident timeline and accepted RACI |
| S3/HEC interrupted | Independent ingest gap alert and retry/DLQ | SQS/HEC/alert IDs |
| Old PAT revoked | Targeted access test fails without harming approved PAT | GitHub audit IDs, accepted scope |
| Provisioning rotation | Both new connection success and old-credential denial | IAM/CAPA sign-off |

**Do not publish the organization service URLs, real user identities, or raw incident
records in a public repository.** Keep filled evidence in the approved system.

## Export a restricted operational observation

`cpatreaper-operator evidence --config CONFIG --output PRIVATE_PATH` creates a
new, non-secret, human-review observation with the last two complete enforcement
run IDs/times and current status metrics. The record is deliberately marked
**unapproved** until Cyber independently verifies underlying run logs, GitHub
effects, native audit visibility, pager receipts and SAE/CAPA evidence. It
never changes token or policy state and refuses to overwrite an old observation.
