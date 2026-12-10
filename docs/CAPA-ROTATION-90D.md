# Ninety-day rotation CAPA and credential lifecycle

The screenshot lists a **not-started** CAPA for the 90-day rotation. This repository now tracks non-secret rotation obligations, reminders and independent evidence review. The CAPA itself, IAM/SCIM connector support and a real rotation remain **external responsibilities** until completed and evidenced.

```mermaid
stateDiagram-v2
    [*] --> Active: Register 90-day obligation
    Active --> Active: Reminder 30/15/5/1 days
    Active --> Overdue: Due date passes
    Active --> PendingReview: Submit actual cutover evidence
    Overdue --> PendingReview: Submit remediation evidence
    PendingReview --> Verified: Independent Cyber review
    Verified --> [*]
```

## Control design

- Record only an approved reference (`github-token-id:123` or `approved-reference:SCIMXXXX`), token type, business purpose, owner identity, issued/due dates and change ticket. **Never register the secret string or a raw PAT.** Pydantic prevents planned obligations exceeding 90 days from issue to due. The registry does not issue or rotate credentials.
- Scheduled worker checks publish one durable event at the applicable severity stage: 30, 15, 5 and 1 day before the deadline, or overdue. An event is produced at most once per stage; late registrations emit only the most urgent stage. Events enter the existing notification outbox and Splunk adapter.
- An operator submits the actual rotation and old-token revocation evidence; a **different Cyber identity** must verify. A submitted record remains `pending_review` and counts as open until verified. An expired/overdue record makes `/readyz` unhealthy and triggers `CPATReaperRotationOverdue`—it does not claim that the prior credential was automatically revoked.
- Actual IAM SCIM cutover requires the IdP/vault owner to prove connector continuity, old credential access denial, and the rotation schedule. If the connector cannot rotate without disruption, open/review a Cyber exception; never auto-extend approved access indefinitely.
- Migration tokens have a separate absolute program deadline: policy exceptions for migration/discovery must not exceed the earlier of migration end and go-live + 90 days.

## Authenticated API contract

| Endpoint | Role | Result |
| --- | --- | --- |
| `POST /v1/rotations` | operator | Register an immutable 90-day obligation with non-secret reference |
| `GET /v1/rotations` | viewer | Recent rotation obligations (use protected internal API only) |
| `POST /v1/rotations/{id}/evidence` | operator | Mark cutover proof submitted, not verified |
| `POST /v1/rotations/{id}/verify` | cyber | Independently verify completion |
| `GET /metrics` | internal monitor | `rotation_overdue_count` and `rotation_pending_review_count` |

The CLI `cpatreaper --config CONFIG rotation-notify` triggers deadline notices without running a GitHub mutation. It should normally be invoked by the recurring worker. All source and evidence fields are sanitized and audited.

## CAPA external completion evidence

Record the CAPA number, originating issue, accountable IAM/Ops owner, approved 90-day window, compensating control, milestones and closure reviewer in the enterprise CAPA system. Attach evidence of the end-to-end SCIM/migration cutover, old credential revocation and lack of service interruption. Merely having these API endpoints is **not** proof the CAPA is completed.
