# GitHub audit S3 stream to Splunk: classic-token creation evidence

Cyber Risk-808 explicitly requires **Splunk alerts on every classic PAT creation**. The screenshot states that GitHub events currently reach **S3 only**, and the pipeline to Splunk belongs to Cyber. PATReaper's existing Splunk HEC destination only sends **PATReaper application events**, not GitHub-native creation events. This guide defines an opt-in processing path and clearly identifies the platform's coverage boundary.

```mermaid
flowchart LR
    Github[GitHub Enterprise audit] --> S3[Cyber-controlled S3 stream]
    S3 --> Consumer[Cyber-managed ingestion and replay queue]
    Consumer --> Normalize[Bounded PATReaper audit classifier]
    Normalize --> HEC[Approved Splunk HEC]
    HEC --> Classic{Event certainty}
    Classic -->|Confirmed classic| Alert[Cyber creation alert]
    Classic -->|Potential classic| Review[Cyber urgent verification alert]
    Classic -->|Fine-grained| Other[Separate optional scope]
    Consumer --> Health[Ingestion batch receipts]
    Health --> Pager[Independent stream-health alerts]
```

## Source event semantics: critical safeguard

- GitHub documents `personal_access_token.create` specifically as **fine-grained** PAT creation; **do not** use it alone to certify classic creation. [Official security event reference](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/security-log-events).
- GitHub also documents `oauth_access.create` as OAuth access token generation; classic PATs can appear in OAuth-oriented audit categories. **That action alone does not identify the credential type.** When `programmatic_access_type` unequivocally says `personal_access_token` or an accepted classic-v1 alias, the bridge marks `confirmed_classic_creation`. Otherwise it marks `possible_classic_creation`, which MUST still alert Cyber for review, not be discarded.
- A missing GitHub event is not evidence that a PAT was not created. The vendor must confirm whether all classic creation events in the exact enterprise account model appear in the enterprise stream. Complete the approved/unapproved creation test; document ingestion latency and missing-event blind spots. This remains an external **go-live blocker** until proven.
- The Cloud SAML governance adapter enumerates SSO authorizations, not every token created in a user's account. New user-issued classic PATs may remain unobservable until authorized; avoid claiming instantaneous universal deletion.

## Run the optional bridge on a Cyber-managed ingest host

GitHub S3 streaming uses compressed JSON files under a timestamped key (for example `YYYY/MM/DD/HH/MM/<uuid>.json.log.gz`). GitHub documents **at-least-once** delivery: replay/duplicates are expected. The Cyber pipeline must download each authorized S3 object to an isolated managed worker, verify lineage and deliver a file to `scripts/forward_github_audit.py`. No S3 credentials or Splunk tokens belong in source control.

```bash
# Dry run: parse and count, no network requests, no token values printed.
PYTHONPATH=src python scripts/forward_github_audit.py /secure/objects/audit.json.log.gz

# Only after Cyber approves delivery. HEC token comes from approved vault mount.
PYTHONPATH=src python scripts/forward_github_audit.py /secure/objects/audit.json.log.gz \
  --send --hec-url https://splunk.example.invalid/services/collector/event \
  --hec-secret-file /run/secrets/cpatreaper/splunk-hec \
  --ca-bundle /etc/ssl/certs/corporate-ca-bundle.pem
```

The bridge reads bounded JSON/JSONL/GZIP, rejects corrupt files, deduplicates source event IDs **within the file**, strips `hashed_token`, full token values and unneeded user metadata, and sends normalized creation signals. It sends a separate `stream_batch_observed` heartbeat even for a file without a PAT-creation event. **Cross-file duplicate suppression is the responsibility of the Splunk search/aggregation keyed by event ID.** If HEC returns an error, the job exits unsuccessfully; Cyber's queue must retry and dead-letter. Do not consider an HTTP 200 sufficient proof of an alert being acted upon.

## Splunk artifacts

- [Classic-token creation search](../deploy/splunk/classic-pat-creation.spl): alerts for both confirmed and possible classic events. Replace the approved index placeholder, validate JSON extraction against actual HEC records, set a reasonable alert window, dedup key and receiver.
- [Stream health search](../deploy/splunk/audit-stream-health.spl): batch heartbeat receipts and ingest gaps. Combine with S3 arrival observations; a quiet GitHub environment may legitimately produce no file for a while.
- [Control action correlation](../deploy/splunk/control-enforcement-correlation.spl): distinguishes observed creation/authorization from actual CPATReaper remediation outcomes.

**Acceptance probe:** Create approved and unapproved disposable classic tokens on the exact source enterprise, capture native audit events at S3, verify conditional classification, index in Splunk, show both alerts (including owner and timestamp), compare against actual inventory and action outcome, verify Cyber receipt/acknowledgement. Test duplicate delivery, stream interruption, malformed gzip, HEC failures and replay. Preserve sample event schema with identifiers redacted, never the PAT string.

## SQS redrive and optional Cyber bridge

In addition to the existing bounded local-file audit-bridge, a separate installed
`cpatreaper-audit-sqs` CLI consumes approved S3 ObjectCreated notifications via
SQS. It verifies bucket and key prefix, enforces object/record limits, uses an
AWS workload identity, and only acknowledges SQS **after** Splunk HEC accepts all
sanitized events in the notification. Cyber must configure a real DLQ, stream
freshness monitoring and saved-search alert delivery with event-id deduplication.
See [S3/SQS operations](S3-SQS-OPERATIONS.md) for exact approval, IAM and test
steps. No native classic-PAT creation guarantee is inferred from an accepted
HTTP 200, a successful classification mock or a fine-grained creation event.
