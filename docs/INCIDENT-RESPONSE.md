# Incident response and operational failure runbook

For any uncertain GitHub write, follow [reconciliation and recovery](RELIABILITY-AND-RECOVERY.md) before considering a new destructive request. Never reset an action or clear a journal simply to make monitoring green.

This procedure is an engineering template. A production deployment must assign primary/backup responders, paging destinations and escalation deadlines before go-live. Stopping PATReaper can stop *deletion*, not unauthorized GitHub access.

```mermaid
flowchart TD
    Alarm[Independent alarm or confirmed token compromise] --> Triage{Control healthy?}
    Triage -->|No| Pause[Pause destructive operations]
    Pause --> Snapshot[Preserve audit, jobs and last complete inventory]
    Triage -->|Yes| Identity[Validate owner, token type and target]
    Snapshot --> Identity
    Identity --> Contain{Is token protected or provisioning critical?}
    Contain -->|Yes| Change[Coordinated identity cutover and manual containment]
    Contain -->|No| Verify[Use approved targeted revocation path]
    Change --> Verify
    Verify --> Recon[Re-inventory and check access denied]
    Recon --> Report[Notify Cyber and affected owner, retain evidence]
    Report --> Recover[Reauthorize service only after independent review]
```

## First response

1. Identify whether the alert is a missed schedule, inventory failure, unreadable approval policy, App-authentication error, delivery backlog, database outage, unknown permission schema, or a confirmed compromised PAT.
2. Preserve correlation IDs, audit-chain export and GitHub's non-secret request IDs. Restrict access to reports containing user identity or token metadata; never extract or transmit PAT values.
3. Pause destructive automation if policy or inventory integrity is in doubt. Do **not** infer that tokens are safe because the process stopped.
4. If the compromised credential is the GHES administrator token, App key, IAM SCIM identity or other protected service account, invoke the separately approved identity replacement and containment runbook. Avoid self-revoking the only functioning control path.
5. Independently validate GitHub state after remediation and distinguish "organization access revoked" from "credential destroyed" in communications.

## Distinct failure paths

| Failure | Immediate check | Recovery evidence |
| --- | --- | --- |
| Missing inventory / pagination drift | Permissions, App installation, GHES version, API quota; stop mutations | Complete inventory snapshot and request trail |
| Read-only scan shows unexpected fine-grained tokens | Verify `token_types`, App PAT permission and policy target | Approved configuration plus type-specific authorization review |
| PostgreSQL unavailable | DB health and backup status; preserve queued actions | Target fingerprint, lock behavior, migrated schema, reconciliation |
| Ambiguous mutation response | Do **not** replay write blindly | Fresh inventory and verified access state |
| Delivery queue backlog | Relays, Splunk HEC and dead letters; page independently | Recipient/index receipt and event ID correlation |
| Expiring migration/provisioning token | Named owner, approved rotation window, connector capabilities | Replacement tested and original removed at deadline |

## Recovery approval

Before resuming, the incident commander/Cyber reviewer confirms inventory completeness, new signed policy if changed, healthy delivery and telemetry, accepted residual exposure, and verified target identity. Record who made each decision and when. For persistent policy violations, obtain a Cyber-approved containment mechanism rather than silently increasing revoke limits or leaving exceptions indefinite.

## Post-incident review

Retain a timeline of creation/authorization/use detection, first observable inventory, policy decision, action submission, confirmed removal, owner notification, pager acknowledgement and remediation. Measure latency against the agreed objective. Review both classic and fine-grained credential effects only if fine-grained governance was explicitly enabled.

## Cyber Risk-808 operational response

Page the **confirmed** primary and secondary SPE responders from independent monitoring, not an alert generated only by the stopped worker. Investigate `worker_healthy`, `scheduled_scan_overdue`, `enforcement_overdue`, `job_stuck` and notification delivery separately. A heartbeat may remain fresh while a GitHub call hangs; a stuck job triggers its own alert. A paused or failed enforcement control does **not** disable GitHub token access. Have Cyber preauthorize safe containment. See [production monitoring](DEPLOYMENT-12H.md).
