# Optional production S3 / SQS / Splunk ingestion

## Separate the evidence feed from token enforcement

```mermaid
flowchart TD
    GitHub[GitHub enterprise audit export] --> S3[Cyber-approved S3 bucket]
    S3 --> Notification[S3 ObjectCreated notifications]
    Notification --> SQS[Approved SQS queue and DLQ]
    SQS --> Role[Restricted AWS workload identity]
    Role --> Consumer[Isolated PATReaper SQS bridge]
    Consumer -->|Sanitized events| Splunk[Splunk HEC]
    Splunk --> Alert[Cyber-owned saved search and alert]
    Consumer -->|Only after all HEC events accepted| Ack[Delete SQS receipt]
    Consumer -->|Delivery fails| Retry[Retain for retry / DLQ]
```

**Required before use:** Cyber verifies native classic-PAT event observability,
that S3 notifications are permitted on the streaming bucket, and that this path
is approved as an integration architecture. `oauth_access.create` is ambiguous
without additional type evidence. `personal_access_token.create` is documented
for fine-grained tokens and is not itself proof of classic creation. A synthetic
unit test is not proof of enterprise coverage.

## AWS platform provisioning checklist

1. Use a **separate** Cyber-managed SQS queue, DLQ and encryption key, with S3
   ObjectCreated event notifications filtered to the intended GitHub audit prefix.
2. Provide an AWS workload role with the narrowest required actions:
   `sqs:ReceiveMessage`, `sqs:DeleteMessage`, `sqs:GetQueueAttributes` only if
   metrics need them, and `s3:GetObject` on the exact audit prefix (plus
   `kms:Decrypt` on approved KMS objects when necessary). Restrict the queue
   policy to the expected S3 source ARN/account. `GetObjectVersion` is required
   where versioned notifications are used. Do not grant broad S3 write/delete.
3. Supply the exact permitted `bucket`, `prefix`, SQS URL and region from an
   approved deployment configuration. They are not secret token values but may
   still be enterprise-sensitive and should not enter a public repository.
4. Supply Splunk HEC credential through Akeyless-injected **read-only file**;
   do not place Splunk or AWS keys in command arguments, commits or logs.
5. Build/scan/sign an isolated runtime with the optional `cpatreaper[aws]` extra
   and an immutable reviewed image digest. Do not mount GitHub App private keys,
   PATs or production database secrets into this AWS bridge.
6. Enable separate monitoring of SQS oldest message age, visible backlog,
   dead-letter queue count, GitHub->S3 freshness, `stream_batch_observed`
   heartbeat, Splunk index and saved-search alert delivery.

## Dry run and controlled forward

```bash
# From an approved machine with a read-only AWS role (no SQS ack/HEC send):
cpatreaper-audit-sqs --queue-url 'https://sqs.REGION.amazonaws.com/ACCOUNT/QUEUE' \
  --bucket 'REPLACE_APPROVED_BUCKET' --prefix 'REPLACE_APPROVED_PREFIX/'

# After Cyber authorizes Splunk delivery and SQS acknowledgement:
cpatreaper-audit-sqs --queue-url 'https://sqs.REGION.amazonaws.com/ACCOUNT/QUEUE' \
  --bucket 'REPLACE_APPROVED_BUCKET' --prefix 'REPLACE_APPROVED_PREFIX/' \
  --send --hec-url 'https://splunk-hec.example.invalid/services/collector/event' \
  --hec-secret-file '/run/secrets/audit/splunk-hec'
```

For an ongoing process use `--forever --send` only inside an approved managed
service. `deploy/audit-sqs.compose.yaml` supplies optional `audit-sqs-probe` and
`audit-sqs-live` profiles. The production AWS image is separate:

```bash
# Build only in the approved build environment and replace placeholders:
docker build -f deploy/Dockerfile.audit-sqs \
  --build-arg CPATREAPER_BASE_IMAGE='REPLACE_APPROVED_IMAGE@sha256:...' \
  -t 'REPLACE_APPROVED_PRIVATE_REGISTRY/bridge:reviewed' .
# Obtain approved digest by scanning/signing, then set CPATREAPER_AWS_IMAGE to it.
```

The bridge consumes up to ten SQS notifications per receive, but defaults to
one, and uses a bounded 3600-second visibility timeout. It rejects unknown event
schemas, unapproved buckets/prefixes, oversized objects, corrupt audit JSON,
and unexpected S3 event types. A **dry-run never deletes** an SQS receipt.

It batches sanitized HEC JSON events and sends a `stream_batch_observed` record
per object. SQS acknowledgement occurs **only after all** records in that
notification have succeeded. The bridge deliberately does not retain plaintext
audit files on disk. Splunk HEC HTTP success is still not proof of indexing or a
human receiving an alert: Cyber must test indexed searches and receipts.

## Retries, duplicates and failure containment

S3/SQS delivers at least once and is not a globally ordered log. The bridge
may successfully deliver some HEC events, crash before deleting the SQS message,
and retransmit them later. Every normalized signal has `event_id` and every
batch has a stable `batch_id`; Splunk must deduplicate them. Configure DLQ
retention, retry thresholds, redrive authorization and independent alerts. Do
not silently drop messages whose event schema cannot be safely interpreted.

An object larger than 16 MiB compressed or 48 MiB decompressed, or more than
100,000 audit records / 10,000 PAT signals, is rejected. This guards resources
but requires a Cyber runbook to repackage oversized audit deliveries or enlarge
an approved bound after reviewing capacity. Source retention remains in S3.

## Cyber acceptance matrix

| Test | Result needed |
| --- | --- |
| Native classic creation | Event actually emitted with provable token type or an accepted gap |
| Approved and unapproved owners | Both trigger the agreed Cyber alert |
| S3->SQS delivery | Exact bucket/prefix event received |
| Splunk | Indexed event + saved-search alert receipt, not merely HTTP 200 |
| Corruption / disallowed bucket | Message not acknowledged, incident and DLQ visible |
| Replay / network timeout | SQS retry, deduplication, no duplicate human page |
| Missing source | Independent monitor reports feed absent |

Full details: [GitHub audit to Splunk](GITHUB-AUDIT-SPLUNK.md) and
[external monitoring](EXTERNAL-READINESS.md).
