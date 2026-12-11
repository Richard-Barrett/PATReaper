# Security architecture and threat model

**Status:** Review artifact for security engineering and independent assessment. This is not a penetration-test report or Cyber accreditation. Use the [security review](SECURITY-REVIEW-2026-12-11.md) alongside the operational [release gates](RELEASE-GATES.md).

```mermaid
flowchart LR
    OIDC[Trusted corporate OIDC] --> API[Control API]
    Approvers[Independent signing keys] --> Policy[Policy and release evidence]
    API --> DB[(PostgreSQL: policy, jobs, journal)]
    Worker[Bounded worker] --> DB
    Worker --> GitHub[GitHub App / GHES admin API]
    GitHub --> Worker
    Worker --> Outbox[Transactional event outbox]
    Outbox --> Splunk[Approved security monitoring]
    GitHub --> Audit[Native audit stream]
    Audit --> Bridge[S3/SQS consumer]
    Bridge --> Splunk
    Monitor[Independent pager] --> Worker
```

## Assets and trust boundaries

| Boundary | High-value assets | Controls implemented | Residual risk / owner |
| --- | --- | --- | --- |
| Operator ↔ API | OIDC identities, roles, control actions | Signed JWT validation and role checks; input schema | Private metrics ingress, gateway rate limits, access review, auth-decision audit logging; platform security |
| Approvers ↔ policy | Ed25519 signing keys, policy and release decisions | Independent Cyber/Platform signatures, target binding, expiry, case-normalized identity checks | Key custody, trusted signer onboarding, outside approval authenticity; Cyber |
| Worker ↔ GitHub | GitHub App private key or GHES site-admin token; org permissions | TLS, target allowlist, action journaling, write budgets, re-inventory | Limited provider API coverage, eventual consistency, site-admin secret blast radius |
| Worker ↔ PostgreSQL | Identity metadata, signed decisions, action history | Target isolation, DB locks, authenticated API | TLS/mTLS at deployment, backups, separate privileges, immutable external audit anchors |
| S3/SQS ↔ Splunk | GitHub native audit records | Prefix and size bounds, normalized signal extraction, bounded forwarding | Event completeness, SQS redrive, HEC index receipt, deduplication, access controls |
| Runtime ↔ monitoring | Heartbeats, run completion, dead letters | Prometheus metrics and alert templates | Independent pager delivery and responder acknowledgment, proven in production |

## Attack scenarios to test

1. **Ambiguous destructive write:** a timeout after a successful GitHub removal; no second write before independently verified resolution.
2. **Approval identity aliasing:** two trust entries with the same human subject under different casing or whitespace; reject dual approval.
3. **Compromised administrator or signing key:** ensure release and policy mutations require genuine independent trust; rotate all affected keys through a documented procedure.
4. **Poisoned webhook or SQS event:** malformed data, replay, oversize object, wrong origin and unapproved prefix must fail closed, with observable dead-letter handling.
5. **Partial inventory:** permission changes, rate exhaustion, disappearing installation, and truncated pagination must not be misinterpreted as empty credential inventory.
6. **Public repository information disclosure:** prohibit publishing corporate identities, internal topology, audit extracts, vault endpoints, and real signed approvals.
7. **Monitoring failure:** stopped worker, inaccessible PostgreSQL, stale S3/Splunk feed, orphaned scheduled job and unresolved action must trigger independent alerts.

## Security assurance gaps

- CodeQL is configured but optional; independent activation and security-events permissions need verification.
- The CI security job scans runtime + optional AWS requirement files, while weekly scheduled security review previously omitted the optional adapter (now included in this patch).
- Only selected core modules are in the strict mypy command; broader type coverage and additional property-based tests are recommended.
- No formal OWASP ASVS assessment, third-party penetration test, production failure exercise, or tenant-isolation certification has been demonstrated.

Use the [incidence response plan](INCIDENT-RESPONSE.md), [recovery procedure](RELIABILITY-AND-RECOVERY.md), and [product roadmap](PRODUCT-ROADMAP.md) for follow-up work.
