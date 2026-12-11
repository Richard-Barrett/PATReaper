# Operations, baseline reset and incident response

## Reconciliation and outcome lifecycle

```mermaid
flowchart LR
    Inventory[Complete inventory] --> Evaluate[Typed exception policy]
    Evaluate --> Intent[Journal intent]
    Intent --> GitHub[Supported GitHub operation]
    GitHub --> Verify[Fresh inventory verification]
    Verify --> Outbox[Audit and notification outbox]
    Outbox --> Monitor[Independent monitoring]
```


## Modes and privileges

`scan` is read-only against GitHub. `scan --enforce` also requires `mutations_enabled: true`, a current signed policy, healthy notification delivery controls, complete inventory, unpaused state, and production release evidence where applicable. The worker uses the same setting for scheduled scans. The API only enqueues work; it does not run a long revocation loop inside an HTTP request.

Default reconciliation interval is 300 seconds, not a guaranteed remediation SLA. Measure inventory/owner lookups, request budgets, queue delay and verified enforcement latency. At 1,700 distinct owners, five-minute Cloud scans can exceed a 15,000/hour installation budget solely through owner lookups; test the actual cardinality and choose an approved cadence. The current adapter re-resolves identities each scan rather than using an unsafe username cache. Opt-in fine-grained tokens with selected repositories require additional per-token repository-list calls; model their impact separately. Secondary limits and provider delays still apply.

## Optional fine-grained access governance

Enable only through `token_types` in a **Cloud** target and confirm the extra GitHub App `Personal access tokens` permission. The worker uses distinct endpoints and typed exception matching; a classic exception cannot preserve a fine-grained PAT. Fine-grained scope inventory includes exact permissions, repository selection and immutable selected-repository IDs. Missing metadata produces a hold on otherwise approved tokens; partial inventory is a hard error. Successful fine-grained mutation removes an **organization grant** and requires a fresh inventory to verify. For a target with any fine-grained type, **baseline operations are rejected**; isolate a classic-only target and new signatures for initial cleanup. See [TOKEN-TYPES](TOKEN-TYPES.md) and [POLICY-DECISIONS](POLICY-DECISIONS.md).

## Baseline reset

First identify all migration, provisioning, CI and legacy automation dependencies. A baseline ignores ordinary exception grants. Explicit protected credentials are held, not silently counted as revoked. Protected tokens require a documented independent rotation/cutover; new replacements must receive their own approval. No rollback can restore a revoked PAT.

```sh
cpatreaper --config /etc/cpatreaper/config.json baseline-plan \
  --requested-by REQUESTER-SUBJECT --ticket CHANGE-ID \
  --dependency-evidence APPROVED-EVIDENCE-REFERENCE --output baseline.json
```

This reads inventory but does not mutate GitHub. Review every target and scope. Cyber and Platform independently sign the exact JSON with `cpatreaper sign`; combine their two signature objects into an array as in INSTALL. The requester cannot be an approver; distinct key bytes and distinct subjects are required.

```sh
cpatreaper --config /etc/cpatreaper/config.json baseline-submit baseline.json \
  --signatures baseline.signatures.json --confirm-environment EXACT-ENVIRONMENT-NAME
```

Submission queues a durable job. The worker must be running. The plan must start within 15 minutes; this is not a promise that 1,700 deletions finish in 15 minutes. Execution has a separate bounded window and pacing. Changes to the inventory, policy, protections or installations require review and a new plan. New credentials observed after execution prevent a clean-slate success claim. Ordinary per-run limits are separate from the reviewed baseline limit.

An interrupted baseline is failed/review-required on worker recovery, not blindly resumed. Inspect action outcomes and fresh inventory, then approve a new exact remaining plan. An action timeout produces an uncertain record; reconciliation verifies actual provider state. Confirmed absence is an observation, not proof of global deletion for the Cloud SAML adapter.

## Pause and recovery

An authorized API operator can pause; resuming via API requires Cyber. CLI pause/resume is a privileged host-administrator operation and must be restricted to authorized operators:

```sh
cpatreaper --config /etc/cpatreaper/config.json pause --subject NAMED-OPERATOR
```

`pause --off` is a deliberate privileged resumption, not an automatic self-healing action. A pause stops subsequent mutations; it cannot cancel a request already accepted by GitHub. Policy expiration, incomplete inventory, invalid schemas, bad approvals or unavailable state must trigger operational response rather than an automatic broadened exception or raised deletion limit.

## Notifications, audit and compromised tokens

Destinations independently receive events from the transactional outbox. `signed_webhook` uses HMAC SHA256 over `timestamp + '.' + canonical JSON` with event ID and timestamp headers. The relay must verify signature/timestamp, deduplicate IDs, resolve corporate recipients, send owner/SPE/Cyber messages and return observable delivery receipts. HTTP acceptance is not proof a human received the message. Retry exhaustion is a visible dead letter; a delivery outage must be paged independently.

`splunk_hec` posts the CPATReaper event to the configured HEC event endpoint and requires a successful HEC response. GitHub native token/admin audit streaming is a separate configuration. Splunk indexing, retention, access controls and audit review are not proven by an HTTP response. Export audit JSONL with `audit-export --output FILE`; external trusted hash anchors or WORM retention are required. The local hash chain alone cannot defeat a privileged complete rewrite/truncation.

`/hooks/security-findings` accepts the documented normalized, target-bound confirmed-compromise record with HMAC timestamp verification and delivery deduplication. Ordinary approval does not keep a confirmed compromised token; protected credentials generate a hold/escalation for coordinated incident containment. This endpoint is not a native Wiz client and its use requires tested provenance/mapping. Never send token values. See the Finding model and API tests for the exact body/header contract.

## Independent monitoring

Liveness only proves the API process is running. Alert on enforcement freshness, `cpatreaper_enforcement_healthy`, absent metrics, unresolved actions, notification age/dead letters, policy expiration and missing organizational coverage. Use an external monitoring/paging system, not only the worker being monitored. `deploy/prometheus-alerts.yaml` supplies rules; actual routes, responder names and acknowledgement drills are external configuration.

A deliberate pause-on-uncertainty protects against incorrect destructive operations but does not automatically block GitHub access. Unauthorized access can persist during outages. Preapprove containment procedures and name primary/backup SPE responders. Exercise worker/scheduler death, database unavailability, revoked App installations, rate limiting and notification outages.

## Dates and lifecycle

Record actual go-live and migration-end dates. Discovery/migration exceptions cannot exceed the earlier of migration end and go-live +90 days. Revoke discovery tokens when their job finishes; don't wait simply because a longer acceptance remains. Keep production migration identities and responsibilities from GitHub/partners distinct from assessment access.

Review/rotate any retained IAM SCIM token every 90 days, with a tested connector cutover. A technical rotation limitation triggers Cyber re-review, not an indefinite exception. An App-based provisioning alternative must be confirmed with the actual connector. Routine automation should migrate to Apps/fine-grained credentials wherever supported.

## Data protection and recovery

Use dedicated PostgreSQL per environment, tested verified-TLS connections, encryption/backups, audited least-privilege roles and reviewed Alembic migrations. The database has migration revisions 0001, 0002 and 0003; these do not establish that a production upgrade or restore has been tested. Audit/snapshot retention must be implemented through an approved data-retention job; no automatic retention deletion is enabled in this release.

After restore, verify target binding, policy signatures/monotonic versions, external audit anchors and remote GitHub state. Do not replay stale baseline approvals. Stored snapshots can contain personal identifiers and token metadata even though they exclude token values; restrict and retain them appropriately.

## Cyber Risk-808 production control changes

Production-enforcement configuration requires `scan_interval_seconds: 43200` (UTC midnight/noon by default), an independent primary/secondary `operations_owners` record, and current Cyber Risk-808 and 30-gate signed evidence. Use `config/cloud.production.example.json` as the read-only starting profile.

Worker liveness is persisted independently every 30 seconds (configurable) even during a long GitHub scan. Monitor `/metrics` from a separate service and deploy `deploy/prometheus-alerts.yaml`: heartbeat stale, missed scheduled bucket, no verified enforcement, stuck run, uncertain revocation, outbox failure and 90-day rotation overdue have distinct alerts. Never use only `/healthz` as proof the cleanup job is working. See [12-hour deployment](DEPLOYMENT-12H.md).

Cyber's S3 stream is NOT the application's outgoing HEC event stream. The opt-in `cpatreaper-audit-bridge` command or `scripts/forward_github_audit.py` classifies GitHub native files; [GitHub/Splunk](GITHUB-AUDIT-SPLUNK.md) explains the fact that GitHub's `personal_access_token.create` is fine-grained, whereas classic events need `oauth_access.create` type evidence.

Track SCIM and migration obligations through `POST /v1/rotations`, evidence submission and independent Cyber verification. `cpatreaper --config CONFIG rotation-notify` publishes notices without any GitHub mutation. See [90-day CAPA](CAPA-ROTATION-90D.md) and [Cyber evidence](GO-LIVE-EVIDENCE.md).
