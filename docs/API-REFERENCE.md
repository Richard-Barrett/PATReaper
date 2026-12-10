# Control-plane HTTP API reference

The FastAPI application is created via `cpatreaper.api:create_app --factory`. Use the generated `/v1/openapi` and the source in `src/cpatreaper/api.py` as the authoritative request/response schema; this page is an operator map, not a substitute for OpenAPI. Production API authentication uses configured RS256 OIDC and role-based authorization.

```mermaid
sequenceDiagram
    participant User as Authorized operator
    participant API as FastAPI control plane
    participant DB as PostgreSQL queue
    participant Worker as Reconciliation worker
    participant GH as GitHub
    User->>API: POST /v1/scans (authorized)
    API->>DB: Enqueue job and audit event
    API-->>User: 202 Accepted
    Worker->>DB: Claim and verify job
    Worker->>GH: Read inventory
    GH-->>Worker: Credential metadata
    Worker->>DB: Decisions and journal
    Note over Worker,GH: Mutations only after independent gates
    Worker->>DB: Verified outcome and notifications
```

## Operational routes

| Method | Path | Function |
| --- | --- | --- |
| GET | `/` | Operator landing page, not an authenticated administration UI |
| GET | `/healthz` | Process liveness only |
| GET | `/readyz` | Process/config/database readiness, not a substitute for enforcement health |
| GET | `/metrics` | Prometheus metrics (restrict at network boundary) |
| GET | `/v1/openapi` | OpenAPI schema for authorized integrations |
| GET | `/v1/status` | Control status and enforcement freshness |
| GET | `/v1/{collection}` | Authorized list collection: inspect OpenAPI for allowed names and pagination |
| POST | `/v1/scans` | Queue read-only or authorized enforcement scan |
| POST | `/v1/policies` | Import approved, signed policy |
| POST | `/v1/baselines` | Queue approved classic-only baseline |
| POST | `/v1/control` | Pause/resume under role checks |
| POST | `/hooks/github` | Optional verified GitHub installation lifecycle events |
| POST | `/hooks/security-findings` | Verified normalized compromise findings; not a native Wiz API |

## Security model

- `viewer`: read permitted control data; `operator`: initiate scans and authorized controls; `cyber`: protected approval/policy operations. Confirm exact route-role mapping in OpenAPI and API tests before deployment.
- Signed policy artifacts are verified independently of the caller's API authorization. Authorization to submit a document is **not** a signature.
- Webhook endpoints require their own cryptographic verification and deduplication; they are not protected merely by relying on the application network.
- Request payloads must never contain raw PAT secrets. Expose metrics and diagnostic endpoints only on approved networks.

## API troubleshooting

`401`/`403` against PATReaper is a caller identity/role issue. `403` from GitHub inventory may indicate missing App permissions, organization installation or scope. Always distinguish which system returned the error and record non-secret request IDs. When a queued job fails, inspect durable job/run status and independent notifications rather than treating HTTP `202` as execution success.

## Credential-rotation evidence APIs (Cyber Risk-808)

`POST /v1/rotations` (operator) accepts the bounded `RotationObligation` model: a non-secret reference, purpose, owner, change ticket and issued/due dates at most 90 days apart. `GET /v1/rotations` (viewer) returns recent protected records. `POST /v1/rotations/{id}/evidence` (operator) records a real cutover evidence reference and sets `pending_review`; `POST /v1/rotations/{id}/verify` (Cyber role) requires an independent reviewer and marks verified. Unreviewed or overdue obligations generate metrics and notices. All operations are audited. See [rotation CAPA](CAPA-ROTATION-90D.md).
