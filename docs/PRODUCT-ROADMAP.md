# First-class product roadmap (proposals — not implemented)

This roadmap proposes strategic enhancements for PATReaper as a **governance application**, not a general-purpose token issuer. It should be discussed with product owners, Cyber, IAM and Platform Engineering before implementation. None of these proposals changes the existing safe classic-only defaults.

```mermaid
flowchart LR
    A[P0: Provider coverage and safety] --> B[P1: Managed reliability]
    B --> C[P2: Operator experience]
    C --> D[P3: Enterprise integrations]
    D --> E[P4: Advanced analytics and productization]
```

| Priority | Concept | Why an operator would want it | Proof required before release |
| --- | --- | --- | --- |
| **P0** | **Provider capability matrix and coverage proofs** | See precisely which PAT types, organizations, accounts and operations are visible/revocable; show blind spots before enabling control. | Read-only tenant probes, reviewed API contracts, false-negative coverage evidence. |
| **P1** | **Reconciliation and incident workbench** | See pending/uncertain writes, cross-reference GitHub evidence, get dual approval for safe resolution or alternate containment. | Formal state machine, tamper-evident journal, chaos tests, security signoff. |
| **P1** | **Production-grade GitOps distribution** | One documented deployment to an approved platform: Helm/Terraform manifests, workload identity, migrations, backup/restore, observability, secrets. | Sandbox install, HA/load tests, immutable image and SBOM attestations. |
| **P2** | **Modern operational console** | A polished, responsive React interface with read-only posture dashboard, token-risk inventory, policy diffs and incident timeline. | OIDC and least-privilege authorization, privacy review, accessibility (WCAG 2.2 AA). |
| **P2** | **Exception/request lifecycle** | Time-bounded requests with independent Cyber + Platform signoff, approvals inbox, reminders, comments and evidence receipt. | Real identity provider integration, separation of duties, immutable signoff trail. |
| **P3** | **SIEM/secret/ITSM connector framework** | Standard contracts for Splunk, Azure Monitor, Akeyless, ServiceNow and PagerDuty without custom one-off scripts. | Contract test harness, retry semantics, dead-letter handling, service-side receipts. |
| **P3** | **Selective credential rotation orchestration** | Coordinate approved replacements, dependency checks, service cutover and retirement; avoid deleting the only working control identity. | Real systems API scope, rollback/forward recovery, maintenance windows. |
| **P4** | **Evidence center and executive reporting** | Export reviewer-ready evidence packs, risk trends, coverage gaps and remediation latency against SLOs. | Data lineage, retention, classification, audit integrity, reproducible exports. |
| **P4** | **Tenant/org scale-out (optional)** | Manage many enterprises or business units with separate keys and databases, if the operating model requires it. | Full tenancy threat model, isolation tests, data residency and separate legal/security review. |

## Recommended order and constraints

**Suggested first milestone:** provider coverage proof + reconciliation workbench. Those reduce the most consequential safety and audit risks. Next, a deployment automation package, and only then the React console and multi-integration workflows.

Keep the product **deny-by-default** for destructive operations, show missing evidence clearly, never call an authorization removal a global PAT deletion, and separate reviewable proposals from accepted features. Related context: [threat model](THREAT-MODEL.md), [known limitations](LIMITATIONS.md), [recovery runbook](RELIABILITY-AND-RECOVERY.md), [release gates](RELEASE-GATES.md).
