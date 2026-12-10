# 12-hour scheduled cleanup and independent monitoring

The Cyber Risk-808 schedule is **twice daily**. A fixed 12-hour UTC epoch-aligned interval runs at **00:00 and 12:00 UTC** (when `schedule_offset_seconds` is zero). This is not a claim that all credential revocations complete at those times or that every PAT is globally destroyed. The selected API's actual effect must be demonstrated in the sandbox.

```mermaid
sequenceDiagram
    participant Host as Approved host
    participant Worker as PATReaper worker
    participant DB as PostgreSQL
    participant GitHub as GitHub API
    participant Monitor as Independent monitoring
    Host->>Worker: Run as managed service
    loop Every heartbeat interval (30 sec)
        Worker->>DB: Persist liveness heartbeat
        Monitor->>DB: Observe exposed /metrics via API
    end
    loop UTC 00:00 and 12:00
        Worker->>DB: Enqueue one deduplicated scan
        Worker->>GitHub: Complete inventory and validated policy
        GitHub-->>Worker: Observed credential authorizations
        Worker->>GitHub: Approved selective mutation only
        Worker->>DB: Verify and audit outcomes
    end
    Monitor->>Monitor: Independent missed/failed scan checks
    Monitor-->>Host: Page named SPE responder on failure
```

## Managed deployment sequence

1. Obtain an authorized approved managed host/container cluster, reachable approved PostgreSQL, corporate ingress for authenticated API, network access to GitHub and controlled Akeyless-injected secret paths. Do not use a developer laptop or GitHub-hosted runner as the permanent job host.
2. Review `deploy/compose.enterprise.yaml` (rootless/nonroot, read-only filesystem, externally injected volumes and immutable image). Set `CPATREAPER_IMAGE` to an approved immutable digest, `CPATREAPER_CONFIG_DIR`, and `CPATREAPER_SECRETS_DIR` to a vault-managed location. The **host** must schedule, restart and monitor the worker. A container restart policy by itself is not monitoring.
3. Begin from `config/cloud.production.example.json`: populate exact enterprise/org/installation IDs, corporate OIDC, distinct **confirmed** primary/secondary owners, approved on-call runbook URL and destinations. `token_types` stays `["classic"]`; leave `mutations_enabled: false` until every gate is verified.
4. Apply migrations (`cpatreaper migrate`) using controlled change processes. Import independently signed target-bound policy. Run `cpatreaper doctor`, then a dry-run `cpatreaper scan`, reconcile inventory with another authoritative source and prove token-specific exception isolation.
5. Configure external Prometheus scraping of the internal `/metrics` endpoint (not publicly exposed). Import `deploy/prometheus-alerts.yaml` into an externally hosted Alertmanager. Assign the actual primary and backup pager receivers, test notification receipt and record acknowledgement times. The metrics endpoint cannot replace an independent monitor.
6. Check `worker_heartbeat_age_seconds` (30-second heartbeat by default), `scheduled_scan_overdue` (15-minute grace after 00/12 UTC), `enforcement_overdue` (completion older than the interval + maximum execution + grace), `job_stuck`, pending notifications and unverified rotation deadlines.
7. Confirm all 30 existing signed release controls **and** all seven Cyber Risk-808 conditions, including the scope decision. Submit and obtain SAE/change approval. **Only then** consider changing `mutations_enabled` to true in a reviewed deployment. The production config validator rejects other than a 12-hour interval when mutations are enabled.
8. Complete sandbox acceptance: two full 12-hour scheduled cycles, real selective revocation, harmless inventory of approved tokens, kill worker, demonstrate alert arrival/acknowledgement, restart and reconcile uncertain requests without blindly repeating them.

## Monitoring contract

| Metric | Intended interpretation | Failure response |
| --- | --- | --- |
| `cpatreaper_worker_healthy` | Heartbeat within configured timeout | Critical page after monitoring `for:` delay, independent of 12-hour scan |
| `cpatreaper_scheduled_scan_overdue` | Current UTC bucket not enqueued by the end of grace window | Critical missed-scan page |
| `cpatreaper_enforcement_overdue` | No verified enforcement in the bounded interval | Critical investigation, not silent continuation |
| `cpatreaper_job_stuck` | A job has run longer than configured maximum | Investigate stalled process and uncertain remote actions |
| `cpatreaper_rotation_overdue_count` | Credentials missing verified rotation evidence beyond deadline | Alert IAM/Cyber and invoke CAPA |
| `cpatreaper_dead_notifications` | Durable outgoing audit/notice delivery exhausted retries | Page delivery and Cyber logging owners |

**Failure safety:** if GitHub inventory is incomplete, database unavailable, policy invalid or outcome uncertain, the application stops further destructive mutations. This DOES NOT block the already-issued PAT's GitHub access. Cyber must approve the incident containment process and residual exposure. A lost heartbeat is not equivalent to a completed scan and `/healthz` is process liveness only.

### Required real-world checks (not executable from this repository)

- Approved host, managed identity, endpoint protection, backup/restore, PostgreSQL TLS, image provenance and patching.
- Out-of-band owner/secondary acknowledgement, SAE change approval and independent monitoring pager drills.
- Hosted DNS/TLS, ingress identity, Akeyless secret rotation/reload, network egress and actual GitHub installation permissions.
- Canary/rollback through **forward recovery**: revocation cannot restore the old token; reissue is a separate approved step.

## Read-only operator checks and independent probes

Before any destructive operation, use `cpatreaper-operator prepare` to hand SPE
the private seven-condition approval kit and `cpatreaper-operator check --config
PATH --database` to identify missing local controls. The `probe` subcommand
checks an approved, restricted HTTPS metrics endpoint. External Prometheus
scrape/Alertmanager templates are in `deploy/` and require independently
approved real paging routes. See [external readiness](EXTERNAL-READINESS.md).
The worker's heartbeat is not a substitute for a host-level and external
monitor: test process death, node death, database unavailability and independent
secondary paging in the authorized environment.
