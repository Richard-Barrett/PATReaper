# Policy decisions, exception approval and baseline semantics

`src/cpatreaper/domain.py` contains the pure `evaluate()` policy function. Signing, target binding and durable persistence are separate responsibilities. This separation makes decisions testable without granting network credentials.

```mermaid
flowchart TD
    C[Credential observed] --> X{Confirmed compromise?}
    X -->|Yes| P{Protected?}
    P -->|Yes| H[Hold for coordinated containment]
    P -->|No| R[Revoke candidate]
    X -->|No| B{Approved baseline?}
    B -->|Yes| P
    B -->|No| A{Matching typed exception?}
    A -->|No| R
    A -->|Yes| M{Valid window and complete metadata?}
    M -->|No metadata| H
    M -->|Expired or unauthorized| R
    M -->|Valid| L{Scope, expiry, count limits pass?}
    L -->|Yes| K[Keep]
    L -->|No, selection ambiguous| H
    L -->|No, unsafe| R
```

## Exception matching

Matches are constrained by immutable numeric owner ID, organization slug, `token_type` (default `classic`), and exact token ID unless `user_wide` is explicitly true. A matching **exact-token** grant takes precedence over a broad owner grant. An expired exact-token exception does not fall back to a broad exception; this prevents bypassing a deliberate expiration.

Approved exception records require a purpose (`discovery`, `migration`, or `provisioning`), ticket, named accountable owner, permitted permissions/scopes, start/end timestamps and a maximum 90-day window. Migration/discovery exceptions also depend on the earlier of approved migration end and go-live plus 90 days. Enterprise-level permissions require specific justification. Prohibited classic destructive scopes are rejected.

Fine-grained permissions are normalized to exact strings such as `repo:contents:read`, `org:members:read`, `repo_selection:selected`, and immutable `repo_id:123456`. **A classic grant never authorizes a fine-grained token**, even if owner and token numeric IDs are identical. Any policy expansion needs new independent signatures and a monotonic version.

## Decision table

| Situation | Decision | Reason / follow-up |
| --- | --- | --- |
| No active matching exception | Revoke candidate | Requires operational mutation gates; not immediately deleted |
| Valid typed token grant and complete matching metadata | Keep | Record exception ID and monitoring evidence |
| Active approval, unknown token scopes or expiration | Hold | Investigate metadata; do not label compliant |
| Approved token exceeds scopes or grant expiration | Revoke candidate | Review underlying token/approval mismatch |
| Owner-wide grant exceeds allowed token count | Hold | Requires human selection; do not choose arbitrary survivor |
| Protected token would otherwise be revoked | Hold | Coordinate independent replacement and incident response |
| Confirmed compromised token | Revoke candidate, or hold if protected | Compromise overrides ordinary approval |
| Classic-only approved initial baseline | Ignore ordinary exceptions | Baseline targets **visible classic records** except protected holds |

## Enforcement is a second, separate gate

A `revoke` decision is an intent, not permission to immediately issue an API mutation. The engine checks signed policy, verified release evidence in production, pause state, complete inventory, bounded action count/percentage, current target, delivery health and provider rate budget. Actions are journaled before dispatch. The provider must observe absence in a fresh inventory before an action is marked confirmed.

The baseline is **classic-only** by code. If `token_types` includes fine-grained tokens, baseline planning/submission/execution fail with `baseline_requires_classic_only_configuration`. This protects the original clean-slate approval from silently becoming a fine-grained cleanup authorization. See [Operations](OPERATIONS.md).
