# Revocation reliability, idempotency, and recovery

A credential deletion or SSO authorization revocation is **not** a reversible transaction. A write may reach GitHub even when the client times out or receives an ambiguous response. PATReaper must therefore not infer failure solely from a transport exception.

```mermaid
stateDiagram-v2
    [*] --> dispatching: Record durable intent
    dispatching --> verification_pending: API response accepted
    dispatching --> uncertain: Exception or interrupted request
    verification_pending --> confirmed_absent: Fresh complete inventory proves absence
    uncertain --> confirmed_absent: Fresh complete inventory proves absence
    uncertain --> unresolved: Still visible, or evidence inconclusive
    verification_pending --> unresolved: Still visible after provider write
    unresolved --> unresolved: Do not automatically reissue write
```

## Guaranteed behavior in this source release

1. Persist an action ID, full target identity, and action intent before sending a GitHub mutation.
2. The API response (including HTTP 204 and HTTP 404) is **not** treated as proof that the credential is gone.
3. Re-inventory the configured scope and confirm absence before setting `confirmed_absent`.
4. If the outcome is `dispatching`, `uncertain`, or `verification_pending` and the credential is still visible, **retain the journal entry and skip re-dispatch**. The run reports `verification_pending` and counts `unresolved_retained`.
5. If a fresh complete inventory proves absence, transition the previous action to `confirmed_absent` without issuing another mutation.
6. If the same previously confirmed-absent identity appears again, stop with `previously_removed_credential_reappeared` instead of deleting it without review.

## Operator procedure for a persistent unresolved action

- **Do not** delete action rows, clear the database, increase the revocation budget, or assume a failed request never reached GitHub.
- Keep external alerting active (`cpatreaper_unresolved_actions`), preserve action and request IDs, timestamps, the target, the signed policy version, and independent GitHub audit evidence.
- Recheck provider inventory completeness, credential identity, authorization state, SSO/grant scope, and the GitHub API effect. A known 403 may be a permission fault, not evidence of safe retry.
- Escalate to the incident commander and authorized Cyber/Platform reviewers for an explicit decision. If the credential must be contained urgently, use the approved independent containment/runbook path, not an automatic replay.
- Any new mutation after an unresolved outcome requires a documented, independently approved reconciliation workflow. **This release intentionally does not provide a self-service action reset.**

## Limitations

This software does not guarantee global classic-PAT destruction on GitHub Cloud. Observations may lag because of provider eventual consistency. A conservative unresolved hold may require human resolution and leave access in place temporarily. Independent monitoring and defined response SLAs are mandatory. See [architecture](ARCHITECTURE.md), [incident response](INCIDENT-RESPONSE.md), and [GitHub coverage limits](LIMITATIONS.md).
