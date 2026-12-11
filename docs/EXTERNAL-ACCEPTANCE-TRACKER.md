# Cyber Risk-808: external acceptance tracker

**Status as of 2026-12-10: engineering readiness advanced; live acceptance NOT demonstrated.**
The source screenshot recorded no fully met condition. This public template must
never be populated with the organization internal names, vault addresses, audit extracts,
production credentials or SAE approvals.

```mermaid
flowchart LR
    Code[Code, tests and templates] --> Sandbox[Approved sandbox tests]
    Sandbox --> Proof[Retained external receipts]
    Proof --> Cyber[Independent Cyber review]
    Cyber -->|Approved| Evidence[Signed seven go-live conditions]
    Cyber -->|Not approved| Block[Production mutation remains blocked]
```

| Screenshot condition | Delivered operator acceleration | Still requires real enterprise evidence | Who signs |
| --- | --- | --- | --- |
| 12-hour cleanup + alert if stops | Worker heartbeat, scheduler and overdue alarms; `cpatreaper-operator check`, restricted `probe`, sanitized `evidence` | Approved host + secrets, two 12-hour cycles, kill-worker and secondary pager receipts | SPE + Cyber |
| Splunk alert for every classic PAT creation | Bounded audit parser, optional S3/SQS bridge, Splunk HEC/saved-search templates, synthetic `drill` | Actual GitHub classic creation event completeness, S3/Splunk source and alert receipts on approved/unapproved tests | Cyber logging |
| Primary and secondary SPE owners | Identity fields and private acknowledgement forms, synthetic signed relay test | Signed primary/backup acknowledgements, rota and independent escalation drill | SPE |
| No-alternative statement + compensating controls | Endpoint matrix, signed gates, file-only secret delivery, preflight checks | GitHub/IdP written answer, scoped entitlement/effect tests, approved Akeyless record and Cyber review | IAM + GitHub + Cyber |
| Change requests and SAE | Private prefilled change package, forward-recovery procedure, dual release gates | Approved SAE review, host/destructive changes and post-change checks | SAE/change owners |
| 90-day rotation CAPA | Due-date registry, reminders, independent verification and evidence worksheet | Official CAPA, actual SCIM/migration cutover, proof prior token lost access | IAM + Cyber |
| **Separate open scope question** | Assessment/migration-planning scope matrix and signed condition | Written answer whether enterprise assessment inventory is covered | Program/Cyber |

## How to hand off

1. In a **private** directory, run `cpatreaper-operator prepare --config CONFIG --output NEW_FOLDER`. Every record remains `BLOCKED`.
2. Review each form with the named service owner. Attach only references to *actual* evidence in the approved records system.
3. Run the non-mutating `check`, `probe`, and `evidence` commands; submit their output for independent review. Use `drill --send` only under an approved ticket.
4. Configure the optional Cyber S3/SQS/Splunk path in its isolated execution environment; prove event observability with disposable classic PATs.
5. Only independent Cyber and Platform signers can approve the final target-bound evidence; the control verifies the signatures at runtime, but cannot prove the referenced records are true.

## Critical native GitHub limitation

A Cloud SAML authorization-removal operation is not guaranteed to delete a
classic token globally. The enterprise and organization access boundary must be
verified against the actual GitHub environment. `personal_access_token.create`
can refer to fine-grained creation; classifying ambiguous OAuth creation as
classic without evidence is prohibited. If native coverage is not sufficient,
Cyber must explicitly accept a revised control or a different supported provider
mechanism. No local code change can create an event or revocation API that
GitHub does not expose.

**Execution boundary:** the included examples keep `mutations_enabled: false`.
No automated workflow should set a release field to PASS or generate a fake
human acknowledgement. Approved change and human release decisions remain a
separate, mandatory step.
