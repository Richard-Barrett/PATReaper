# Security policy

## Security incident path

```mermaid
flowchart LR
    Report[Private report or alert] --> Triage[Security triage]
    Triage --> Pause[Pause unsafe mutations]
    Pause --> Contain[Credential containment and rotation]
    Contain --> Verify[Independent verification]
    Verify --> Learn[Retained incident evidence]
```


Start with the [threat model](docs/THREAT-MODEL.md), [dated security review](docs/SECURITY-REVIEW-2026-12-11.md), and [uncertain-write recovery runbook](docs/RELIABILITY-AND-RECOVERY.md).

Do not file a public issue containing tokens, private keys, personal data or internal enterprise details. Use the repository owner's private vulnerability reporting channel or the approved internal security process. Configure a real reporting destination before deployment; none is invented in this repository.

A Cloud organization fine-grained PAT access removal is **not global credential destruction**; the recipient notification must state the actual effect. The default control is classic-only; optional fine-grained governance requires separate installation permissions, a new target-bound policy and testing. Never treat a PAT approval as authorization to bypass an incident response.

Treat a compromised App key, GHES site-admin token, approver key, configuration store, database operator or runtime host as a high-impact incident. Pause mutations, preserve external evidence, rotate/revoke affected credentials using an independently controlled path and review all actions/policy changes. A compromised protected credential must not remain exempt from incident response simply because it maintains a service.

This source is supplied for controlled evaluation and has not received independent penetration testing or production accreditation. No guaranteed remediation SLA or list of supported production versions is asserted. The supported API contracts and unverified areas are documented in docs/LIMITATIONS.md and evidence/TEST-REPORT.md.
