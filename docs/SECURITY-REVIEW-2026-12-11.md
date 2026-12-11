# Engineering and security review — December 11, 2026

**Scope:** `main` source at the December 11 review, GitHub CI workflow definitions, Python runtime, optional AWS bridge, API, database, credential decision engine, scripts, deployment templates and Markdown documentation. This is a source and offline-test assessment, **not** an authorized live penetration test, dependency advisory certification, production attestation or claim that all defects are found.

```mermaid
flowchart TD
    Inventory[Source and workflow review] --> Findings[Rank findings by impact]
    Findings --> Fixed[Source fixes and regression tests]
    Findings --> External[Requires environment or enterprise evidence]
    Fixed --> CI[Hosted CI and independent review]
    External --> Acceptance[Real integration and Cyber acceptance]
    CI --> Readiness[Go / no-go review]
    Acceptance --> Readiness
```

## Corrected in this patch

| Severity | Finding | Correction | Evidence required |
| --- | --- | --- | --- |
| **High — confirmed** | An unresolved prior GitHub revocation could be resent when the credential remained in inventory following a timeout or a provider-delayed response. | Skip a second mutation for `dispatching`, `uncertain` or `verification_pending`; preserve state and report pending; reconcile only on observed absence. Added regression cases for all three states. | Hosted CI, sandbox timeout injection and controlled end-to-end journal review. |
| **Medium — confirmed** | Approval verifier compared signer subjects case-sensitively; two aliases of the same identity could satisfy the separate-role check. | Normalize whitespace and case for requester/approver independence while retaining distinct cryptographic key requirements. | Separate real-identity provider mapping review and signed-policy tests. |
| **Medium — process gap** | Weekly security workflow audited primary requirements but omitted the optional AWS dependency set. | Include AWS extra installation and requirement audit in weekly workflow. | Next scheduled workflow result. |
| **Low — documentation** | Source docs still said the repository and hosted CI were not created; some public docs named internal participants or internal organizations. | Update project status, generalize personally identifying operational text and provide threat model/recovery guide. | Repository owner/publication classification review. |

## Findings that remain open

| Priority | Concern | Why it matters / next action |
| --- | --- | --- |
| **P0 capability blocker** | Cloud classic-PAT SAML authorization removal is **not** global token destruction, and native classic-PAT creation-event coverage is not proven. | Verify APIs against the exact tenant and review wording with Cyber. An application cannot infer hidden token creation or global deletion. |
| **P1 operational** | No proven approved production hosting, encrypted DB deployment, independent paging/acknowledgment, Akeyless injection, S3/Splunk index receipt, or executed 12-hour cycle. | Complete release/six-go-live evidence with actual owners and real tests before enforcement. |
| **P1 security/governance** | `CODEOWNERS` assignments are examples and currently commented out. Branch protection, independent approvals and the optional CodeQL flag are not independently verified. | Configure real reviewer teams, required branch rules, release environment protection and CodeQL; confirm them via GitHub administration evidence. |
| **P1 security** | Full formal threat-model signoff, public repo content classification, penetration test and provider-side abuse exercises are outstanding. | Security architecture review, ASVS-based controls, threat emulation and controlled red-team engagement. |
| **P2 security** | API lacks in-app per-principal request throttling and comprehensive authn/authz decision event journaling. | Add audited API-gateway limits and structured security logs without sensitive payloads; compare with enterprise IdP controls. |
| **P1 deployment boundary** | `/healthz`, `/readyz`, and `/metrics` are unauthenticated by design for health probes. Exposure to the public internet could reveal operational state. | Require private ingress/mTLS or allowlisted monitoring networks, and verify those controls before production deployment. |
| **P2 reliability** | Persistent ambiguous action state conservatively stops automated re-dispatch, so urgent access removal needs an approved manual containment channel. | Design a dual-approved action-resolution workflow with provider-side evidence and audit-only previews. |
| **P2 supply chain** | Base image and PostgreSQL service image are not digest-locked in all examples; CodeQL may remain disabled. | Pin/promote approved runtime images, turn on CodeQL where entitled, store SBOM and independent build attestations. |
| **P2 architecture** | Limited strict type-check coverage and optional AWS audit consumer has no certified load/chaos test at expected audit volumes. | Expand typing, synthetic 100k+ event and at-least-once replay tests, create failure budgets and SLOs. |
| **P3 usability** | The operational UI is only a small HTML landing page; API and CLI work, but there is no polished, read-only workflow dashboard. | Propose first-class console, status timeline, decision diff and review queues; prioritize after the P0/P1 issues. |

## Evidence and methodology

- Inspected the `main` tree, merges and last CI outcomes through the connected GitHub repository.
- Reviewed the applicable control source (worker, journal, policy, API and auth, GitHub provider, S3/SQS pipeline, release gates), deployment examples and documentation index.
- Ran the offline Python tests and syntax, static repository and documentation checks against the audit working copy. The recorded results are local; the new patch requires hosted CI and PostgreSQL validation before merging.
- `pip-audit`, Ruff, mypy, Bandit, CodeQL and live infrastructure scans were not all available in the offline audit container; prior GitHub CI is not proof of the new patch or future vulnerability status.

## Exit criteria before marking security-ready

**Do not claim P0 or P1 closed by this patch alone.** Merge only after Python 3.12/3.13 tests, PostgreSQL tests, Docker/Compose tests, vulnerability audits and the explicit safety regression tests are green. Production changes still require independent approval, proof of GitHub API effect, real SIEM and paging receipts, and approved change/CAPA evidence.
