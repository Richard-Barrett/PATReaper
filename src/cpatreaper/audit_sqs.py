"""Optional, bounded S3/SQS audit ingress for Cyber-managed Splunk.

This is NOT a guarantee that GitHub emits classic-PAT creation events. It
acknowledges SQS notifications only after the *entire* object's normalized
signals and an ingestion heartbeat are accepted by Splunk. AWS and Splunk
can both deliver at least once; consumers must deduplicate event_id/batch_id.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Callable
from typing import Any
from urllib.parse import unquote_plus, urlsplit

import httpx

from cpatreaper.audit_stream import MAX_COMPRESSED_BYTES, AuditSignal, summarize_bytes
from cpatreaper.config import https
from cpatreaper.domain import SafetyError
from cpatreaper.security import secret_file

MAX_SQS_BODY = 262144
MAX_OBJECTS_PER_NOTICE = 10
MAX_SIGNALS = 10000
BATCH_SIZE = 100


def object_notices(body: str, bucket: str, prefix: str) -> list[tuple[str, str | None]]:
    """Whitelist the S3 notification schema and the exact permitted bucket/key prefix."""
    if (not prefix or not prefix.endswith("/") or prefix.startswith("/") or
            ".." in prefix or any(ord(char) < 32 for char in prefix)):
        raise SafetyError("approved_s3_prefix_required")
    if len(body.encode("utf-8")) > MAX_SQS_BODY:
        raise SafetyError("sqs_message_too_large")
    try:
        document = json.loads(body)
        if isinstance(document, dict) and isinstance(document.get("Message"), str):
            document = json.loads(document["Message"])  # optional SNS envelope
    except (TypeError, ValueError) as exc:
        raise SafetyError("sqs_notification_invalid_json") from exc
    if not isinstance(document, dict) or not isinstance(document.get("Records"), list):
        raise SafetyError("sqs_notification_schema_unknown")
    records = document["Records"]
    if not 1 <= len(records) <= MAX_OBJECTS_PER_NOTICE:
        raise SafetyError("sqs_notification_record_count_invalid")
    keys: list[tuple[str, str | None]] = []
    for record in records:
        if not isinstance(record, dict) or record.get("eventSource") != "aws:s3":
            raise SafetyError("sqs_unexpected_event_source")
        if not str(record.get("eventName", "")).startswith("ObjectCreated:"):
            raise SafetyError("sqs_event_not_object_created")
        s3 = record.get("s3")
        if not isinstance(s3, dict) or not isinstance(s3.get("bucket"), dict) or not isinstance(s3.get("object"), dict):
            raise SafetyError("sqs_s3_record_invalid")
        if s3["bucket"].get("name") != bucket:
            raise SafetyError("sqs_bucket_not_allowlisted")
        raw_key = s3["object"].get("key")
        if not isinstance(raw_key, str) or not raw_key or len(raw_key) > 2048:
            raise SafetyError("sqs_object_key_invalid")
        key = unquote_plus(raw_key)
        if not key.startswith(prefix) or not key or any(ord(char) < 32 for char in key):
            raise SafetyError("sqs_object_prefix_not_allowlisted")
        version_id = s3["object"].get("versionId")
        if version_id is not None and (not isinstance(version_id, str) or len(version_id) > 256):
            raise SafetyError("sqs_version_id_invalid")
        keys.append((key, version_id))
    return keys


def read_object(s3: Any, bucket: str, key: str, version_id: str | None) -> bytes:
    kwargs = {"Bucket": bucket, "Key": key}
    if version_id:
        kwargs["VersionId"] = version_id
    response = s3.get_object(**kwargs)
    if (not isinstance(response.get("ContentLength"), int) or
            response["ContentLength"] < 0 or response["ContentLength"] > MAX_COMPRESSED_BYTES):
        raise SafetyError("s3_audit_object_too_large_or_unbounded")
    body = response["Body"]
    try:
        raw = body.read(MAX_COMPRESSED_BYTES + 1)
    finally:
        body.close()
    if not isinstance(raw, bytes) or len(raw) > MAX_COMPRESSED_BYTES:
        raise SafetyError("s3_audit_object_too_large")
    if len(raw) != response["ContentLength"]:
        raise SafetyError("s3_audit_object_truncated")
    return raw


def send_hec(signals: list[AuditSignal], counts: dict[str, int], batch_id: str,
             url: str, secret_path: str, ca_bundle: str | None = None,
             client_factory: Callable[..., Any] = httpx.Client) -> int:
    if len(signals) > MAX_SIGNALS:
        raise SafetyError("s3_audit_signal_count_exceeds_sqs_budget")
    url = https(url)
    if not url.endswith("/services/collector/event"):
        raise SafetyError("expected_splunk_hec_event_endpoint")
    secret = secret_file(secret_path).decode("utf-8")
    headers = {"Authorization": "Splunk " + secret, "Content-Type": "application/json"}
    packets = [{"event": signal.model_dump(mode="json"), "source": "github-enterprise-audit-s3",
                "sourcetype": "cpatreaper:github:audit"} for signal in signals]
    packets.append({"event": {"kind": "stream_batch_observed", "batch_id": batch_id, "counts": counts},
                    "source": "github-enterprise-audit-s3", "sourcetype": "cpatreaper:github:audit-bridge"})
    with client_factory(verify=ca_bundle or True, timeout=20, follow_redirects=False) as client:
        for start in range(0, len(packets), BATCH_SIZE):
            # Splunk HEC event endpoint accepts several newline-separated JSON event objects.
            batch = packets[start:start + BATCH_SIZE]
            body = b"\n".join(json.dumps(item, separators=(",", ":"), sort_keys=True).encode("utf-8")
                              for item in batch)
            try:
                response = client.post(url, content=body, headers=headers)
                success = response.status_code == 200 and response.json().get("code") == 0
            except (httpx.HTTPError, ValueError) as exc:
                raise SafetyError("splunk_hec_delivery_unconfirmed") from exc
            if not success:
                raise SafetyError("splunk_hec_delivery_unconfirmed")
    return len(packets)


def consume_once(sqs: Any, s3: Any, queue_url: str, bucket: str, prefix: str,
                 sender: Callable[[list[AuditSignal], dict[str, int], str], int],
                 *, send: bool = False, max_messages: int = 1) -> dict[str, int | str]:
    if not 1 <= max_messages <= 10:
        raise SafetyError("sqs_batch_size_invalid")
    # One receive only. An operator's dry run never acknowledges a message.
    received = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=max_messages,
                                   WaitTimeSeconds=10, VisibilityTimeout=3600)
    totals: dict[str, int | str] = {"messages_seen": 0, "objects_checked": 0, "signals_seen": 0,
                                    "hec_events_sent": 0, "messages_acknowledged": 0,
                                    "mode": "forward" if send else "dry_run"}
    for message in received.get("Messages", []):
        totals["messages_seen"] += 1
        notices = object_notices(message["Body"], bucket, prefix)
        for key, version in notices:
            raw = read_object(s3, bucket, key, version)
            signals, counts = summarize_bytes(raw)
            totals["objects_checked"] += 1
            totals["signals_seen"] += len(signals)
            if send:
                # Include the source and version in the correlation ID but never expose
                # bucket/key or original event body to Splunk.
                correlation = hashlib.sha256((bucket + "\n" + key + "\n" + (version or "")).encode()
                                             + hashlib.sha256(raw).digest()).hexdigest()
                totals["hec_events_sent"] += sender(signals, counts, correlation)
        if send:
            # Never acknowledge until *all* objects in the notification succeed.
            # Partial HEC delivery remains at-least-once and requires Splunk dedup.
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=message["ReceiptHandle"])
            totals["messages_acknowledged"] += 1
    return totals


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bounded AWS S3/SQS GitHub audit ingress (dry-run default)")
    parser.add_argument("--queue-url", required=True, help="Approved SQS URL (non-secret)")
    parser.add_argument("--bucket", required=True, help="Exact approved S3 bucket name")
    parser.add_argument("--prefix", required=True, help="Approved S3 audit-log key prefix")
    parser.add_argument("--send", action="store_true", help="Forward to Splunk and acknowledge SQS only on success")
    parser.add_argument("--hec-url", help="HTTPS Splunk HEC event endpoint")
    parser.add_argument("--hec-secret-file", help="Vault-injected HEC token file")
    parser.add_argument("--ca-bundle", help="Approved CA bundle")
    parser.add_argument("--max-messages", type=int, default=1)
    parser.add_argument("--forever", action="store_true", help="Poll continuously in an approved managed service")
    args = parser.parse_args(argv)
    try:
        parsed = urlsplit(args.queue_url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or
                parsed.query or parsed.fragment or
                not (parsed.hostname.endswith(".amazonaws.com") or
                     parsed.hostname.endswith(".amazonaws.com.cn"))):
            raise SafetyError("approved_aws_sqs_https_url_required")
        if args.send and not all((args.hec_url, args.hec_secret_file)):
            raise SafetyError("hec_configuration_required")
        if args.forever and not args.send:
            raise SafetyError("continuous_dry_run_not_supported")
        # Load AWS SDK only for this optional ingress and use the managed workload's IAM role.
        try:
            import boto3
        except ImportError as exc:
            raise SafetyError("boto3_optional_aws_extra_required") from exc
        sqs, s3 = boto3.client("sqs"), boto3.client("s3")
        def sender(signals: list[AuditSignal], counts: dict[str, int], batch: str) -> int:
            return send_hec(signals, counts, batch, args.hec_url, args.hec_secret_file, args.ca_bundle)
        while True:
            result = consume_once(sqs, s3, args.queue_url, args.bucket, args.prefix, sender,
                                  send=args.send, max_messages=args.max_messages)
            print(json.dumps(result, sort_keys=True), flush=True)
            if not args.forever:
                return 0
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        error = str(exc) if isinstance(exc, SafetyError) else type(exc).__name__
        print(json.dumps({"status": "failed", "error": error}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
