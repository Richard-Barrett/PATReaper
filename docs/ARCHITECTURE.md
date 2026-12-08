# Architecture and contracts

## Component architecture

```mermaid
flowchart LR
    Cyber[Cyber and Platform signatures] --> Policy[Policy store]
    User[OIDC operators] --> API[FastAPI]
    API --> Queue[Durable jobs]
    Queue --> Worker[Worker]
    Worker --> GitHub[GitHub App or GHES admin adapter]
    Policy --> Worker
    Worker --> DB[Snapshots and action journal]
    DB --> Outbox[Notification outbox]
    Outbox --> Splunk[Splunk and signed relay]
```


```text
Cyber signer ----\
                  > signed policy/reset/release evidence -> verified SQL records
Platform signer -/

OIDC control API -> durable job queue -> single-executor worker
                                          |
Akeyless-delivered files -> App JWT -> installation tokens (Cloud)
                        -> site-admin PAT (GHES only)
                                          |
                         inventory -> policy decision -> intent journal
                                          |
                            supported revocation -> re-inventory
                                          |
                        audit chain + transactional notification outbox
                                          |
                        signed relay / Splunk HEC -> downstream evidence

Independent monitor -> readiness/enforcement age/backlog -> named SPE on-call
Native GitHub audit streaming ----------------------------> Splunk (external)
```

The application is one target per database. A target fingerprint covers environment, product mode, host, enterprise and organizations. Baselines additionally bind mutable installation/protection settings. SQLAlchemy persists policy versions, scan runs, snapshots, actions, jobs, control state, webhook deliveries, compromise findings, audit chain and independent destination outbox entries. Alembic owns schema upgrades.

The API never exposes policy editing without authorization and cryptographic approval. `viewer` reads control data, `operator` enqueues scans/baselines or pauses, `cyber` imports signed policies and resumes through the API. A privileged host administrator can still change configuration/CLI state: protect the runtime and trust store accordingly. Signature validation proves possession of configured keys, not corporate identity or the truth of attached evidence.

The policy engine is a pure function. It binds owner IDs rather than names; exact-token rules take precedence over broad owner grants. Owner-wide over-capacity produces a hold rather than choosing arbitrary credentials to keep. Unknown scopes/expiry are held only when an otherwise applicable approval cannot be proven; no approval yields revocation. Protected service tokens are visible holds. No secret token values are stored or requested by policy/notification interfaces.

Mutations require complete inventory before action, current signed policy, operational gates, count/fraction limits, rate budget and exact credential mapping. Classic Cloud SAML DELETE requests use SAML authorization IDs, not PAT IDs. Opt-in fine-grained Cloud actions use a separate per-grant POST endpoint with a type-specific ID; both actions still require re-inventory. The journal is written before dispatch. Mutations are not automatically retried on transport error; a later fresh observation reconciles them. A 204 or 404 alone is not confirmed absence. A provider API outage or partial pagination never means zero tokens.

GET retries are bounded and respect Retry-After/reset limits. Pagination stays on the configured origin and resource path, cannot loop, and has a page cap. TLS verification is mandatory, configurable for corporate CAs, with no automatic redirects or environment proxy trust. Installation tokens are short-lived and refreshed with a margin; App JWTs use RS256 and bounded lifetime.

PostgreSQL advisory locks serialize control operations and worker execution. Local SQLite uses file/transaction locks for tests and demonstration. These are coordination mechanisms, not a formal distributed exactly-once guarantee under every network partition. DB connection-loss/failover and capacity must be tested in the intended deployment.

Notification delivery is at least once: downstream systems must deduplicate immutable event IDs. A successful HTTP response is relay acceptance, not owner receipt. Audit chains require external retained anchors to detect a privileged rewrite. Secret files are an integration boundary for Akeyless, not an embedded vendor client. The normalized compromise endpoint requires a trusted integration to translate verified findings; it does not scan Wiz directly.
