# SAE/change request package: deployment, live mutation and recovery

The screenshot says change requests are **not started**. Suggested change coordinators are not necessarily authorized approvers. This template gives enterprise change management the concrete information needed; the application cannot create an approved SAE or CAB change record on its own.

```mermaid
flowchart TD
    Draft[Technical design and failure tests] --> Security[SAE review]
    Security --> Change[Approved deployment change]
    Change --> Dry[Read-only deployment and two scheduled test cycles]
    Dry --> Review[Cyber/SPE independent decision]
    Review --> Mutate[Separate approved destructive-change window]
    Mutate --> Verify[Observed GitHub effect and SIEM proof]
    Verify --> Closure[Capture evidence and close change]
    Verify -->|Failure| Recover[Pause actions, incident response, approved token replacement]
```

## Records to provide

1. **Deployment change**: exact image digest, reviewed PR/CI run, runtime identity, GitHub App installation permissions, host/network topology, PostgreSQL backup/restore, TLS/CA, Akeyless secret paths, 12-hour worker schedule, heartbeat, alert destinations and runbook.
2. **Security/SAE review**: endpoint authorization matrix, classic PAT necessity, least-privilege scopes, external log coverage, token-specific exception safeguards, immutable audit references, threat model and known limitations.
3. **Controlled mutation change**: exact environment/organizations and inventory fingerprint, approved Cyber policy, initial cleanup plan, blast-radius controls, signed approval, maintenance coordination and confirmation from provisioning/migration owners.
4. **Forward recovery**: pause control, preserve job/action/audit state, reconcile remote token status; if a credential is revoked, issue and approve a **new** credential through the vault. Never claim that rollback can restore a deleted PAT.
5. **Evidence closure**: start/finish timestamps, changed resources, verified denial of access, owner notification receipt, Splunk indexed event, alert/acknowledgement, missed-scan drill and named approvers.

The application **must not** flip `mutations_enabled` automatically. Controlled production execution requires both signed release gates and the signed Cyber Risk-808 go-live record, plus the external deployment/change authorization.
