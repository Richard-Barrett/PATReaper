# Cyber Risk-808: December 10 go-live control implementation

This maps the **December 10, 2026 screenshot** to engineering work and external evidence. The source reports that the risk acceptance was accepted on December 9. **Acceptance of risk is not proof that the six go-live conditions passed.** This source report records the cleanup, Splunk, primary/secondary, no-alternative/vault, change, and rotation-CAPA conditions as not met, partly met, or not started.

```mermaid
flowchart TD
  Source[Cyber Risk-808 screenshot] --> Six[Six go-live conditions]
  Six --> Code[Implementation tests and controls]
  Six --> Evidence[Real external owners and evidence]
  Code --> Gate{Signed cyber-risk evidence approved?}
  Evidence --> Gate
  Gate -->|No| Block[Production mutations blocked]
  Gate -->|Yes| Release[Also require 30 release controls and independent approvals]
```

## Acceptance matrix (source-derived, not a claim of completion)

| Screenshot condition | As-of December 10 status | Engineering deliverable in this repository | External evidence required |
| --- | --- | --- | --- |
| Cleanup every **12 hours**, alert when it stops | **Not met** | UTC 00:00/12:00 scheduling, heartbeat, missed-scan, stuck-job and verified-enforcement metrics; independent Prometheus rules, Docker production profile | Approved host/network, SAE review, two real 12-hour cycles, kill/restart/pager test and acknowledged response |
| **Splunk alert for every classic PAT creation** | **Not met** | Conservative OAuth/classic audit classifier, opt-in bounded S3-file bridge, HEC forwarding, Splunk saved-search templates, audit-stream receipt | Cyber S3-to-Splunk connection, observed classic-event schema, two creation probes (approved/unapproved), event coverage proof and alert receipt |
| Primary and secondary SPE ownership | **Partly met** | Explicit distinct operational identities, on-call runbook URL, heartbeat-based failure routing | Proposed backup personally acknowledges ownership, on-call rota, tested escalation and recorded ownership |
| Written no-alternative statement and compensating controls | **Partly met** | Endpoint-specific evidence matrix, approved-vault injection guide, protected-identity handling, signed exception policy | Written GitHub/IdP confirmation for actual use cases, Akeyless approved for credentials, scope and minimum-access signoff |
| Change requests / SAE | **Not started** | Change-record template, exact deployment/rollback and go/no-go procedures | Actual approved change records and SAE signoff; proposed coordinators must not be treated as approvers |
| CAPA for **90-day rotation** | **Not started** | Rotation registry with 90-day hard cap, 30/15/5/1/overdue notices, independent Cyber evidence review, metrics | Named CAPA owner, CAPA record, demonstrated actual IAM/SCIM or migration rotation and cutover, Cyber closure |

**Additional scope question in the source assessment:** Does “migration planning” include assessment inventory and enterprise endpoints in the assessment appendix? The accountable program and risk owners must record a written decision; the separate `assessment_inventory_scope` evidence gate blocks completion until that evidence exists. Keep named correspondence in a restricted change record, not this public source tree.

## Why full screenshot compliance cannot be asserted from source code

The deployment, named owners, Cyber approval, GitHub vendor responses, managed S3/Splunk accounts, approved vault, change requests and CAPA live in enterprise systems not accessible to this repository. Documentation placeholders and passing unit tests are not evidence that these systems are configured.

`config/cyber-risk-808.example.json` starts with every condition `BLOCKED`. Production mutations additionally require a current **Cyber- and Platform-signed** document whose target hash matches the deployment. Run `cpatreaper --config CONFIG check-go-live CYBER_DOCUMENT` for a syntax/evidence-completeness check; actual Cyber reviewers must verify the references. See [GO-LIVE-EVIDENCE](GO-LIVE-EVIDENCE.md), [12-hour operations](DEPLOYMENT-12H.md), [GitHub audit logging](GITHUB-AUDIT-SPLUNK.md), [rotation CAPA](CAPA-ROTATION-90D.md) and [scope decision](SCOPE-DECISION.md).

## Operator-ready handoff

The installed `cpatreaper-operator prepare` command creates PRIVATE templates covering
all six screenshot conditions plus assessment-inventory scope. Nothing starts
accepted: status CSV and signed-evidence JSON always begin BLOCKED. SPE can run
`cpatreaper-operator check --config ... --database` to identify local blockers;
Cyber can run the separate S3/SQS audit bridge to validate actual event delivery.
Use [handoff recipes](HANDOFF-RECIPES.md), [external readiness](EXTERNAL-READINESS.md),
and [S3/SQS operations](S3-SQS-OPERATIONS.md). These improvements reduce manual
configuration, not the need for real approvals or live evidence.
