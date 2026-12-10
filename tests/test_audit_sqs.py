"""Synthetic AWS audit ingestion tests; no AWS account or corporate secrets needed."""
from __future__ import annotations

import gzip
import io
import json
from urllib.parse import quote_plus

import httpx
import pytest

from cpatreaper.audit_sqs import consume_once, object_notices, send_hec
from cpatreaper.audit_stream import AuditSignal
from cpatreaper.domain import SafetyError


BUCKET = "approved-audit-bucket"
PREFIX = "github/enterprise/"
QUEUE = "https://sqs.us-east-1.amazonaws.com/123456789012/approved-audit"


def notice(key="github/enterprise/audit log.json.gz", bucket=BUCKET):
    return json.dumps({"Records": [{"eventSource": "aws:s3", "eventName": "ObjectCreated:Put",
        "s3": {"bucket": {"name": bucket}, "object": {"key": quote_plus(key), "versionId": "v123"}}}]})


class FakeStream:
    def __init__(self, raw):
        self.body = io.BytesIO(raw)
        self.closed = False
    def read(self, count):
        return self.body.read(count)
    def close(self):
        self.closed = True


class FakeS3:
    def __init__(self, raw):
        self.raw = raw
        self.stream = None
    def get_object(self, **kwargs):
        assert kwargs == {"Bucket": BUCKET, "Key": "github/enterprise/audit log.json.gz", "VersionId": "v123"}
        self.stream = FakeStream(self.raw)
        return {"ContentLength": len(self.raw), "Body": self.stream}


class FakeSQS:
    def __init__(self, body):
        self.body = body
        self.deleted = []
    def receive_message(self, **kwargs):
        assert kwargs["MaxNumberOfMessages"] == 1
        assert kwargs["VisibilityTimeout"] >= 300
        return {"Messages": [{"Body": self.body, "ReceiptHandle": "synthetic-receipt"}]}
    def delete_message(self, **kwargs):
        self.deleted.append(kwargs)


def sample():
    return gzip.compress(json.dumps({"action": "oauth_access.create", "_document_id": "event-12345678",
                                     "programmatic_access_type": "classic_pat", "hashed_token": "NEVER-LOG"}).encode())


def test_valid_notice_handles_s3_encoded_key_and_sns_envelope():
    assert object_notices(notice(), BUCKET, PREFIX) == [("github/enterprise/audit log.json.gz", "v123")]
    assert object_notices(json.dumps({"Message": notice()}), BUCKET, PREFIX) == [
        ("github/enterprise/audit log.json.gz", "v123")]


@pytest.mark.parametrize("body,bucket,prefix", [
    (notice(bucket="other-bucket"), BUCKET, PREFIX),
    (notice(key="not-allowlisted/audit"), BUCKET, PREFIX),
    ("{broken", BUCKET, PREFIX),
    (json.dumps({"Records": [{"eventSource": "aws:iam"}]}), BUCKET, PREFIX),
    (json.dumps({"Records": []}), BUCKET, PREFIX),
])
def test_reject_untrusted_notifications(body, bucket, prefix):
    with pytest.raises(SafetyError):
        object_notices(body, bucket, prefix)


def test_sqs_dry_run_does_not_acknowledge_or_send():
    sqs, s3 = FakeSQS(notice()), FakeS3(sample())
    def sender(*_):
        raise AssertionError("No HEC should be contacted during dry run")
    result = consume_once(sqs, s3, QUEUE, BUCKET, PREFIX, sender)
    assert result["signals_seen"] == 1
    assert result["messages_acknowledged"] == 0
    assert sqs.deleted == []
    assert s3.stream.closed is True


def test_sqs_acknowledges_only_after_verified_hec():
    sqs, s3 = FakeSQS(notice()), FakeS3(sample())
    identifiers = []
    def sender(signals, counts, batch):
        assert signals[0].classification == "confirmed_classic_creation"
        assert counts["processed"] == 1
        assert "NEVER-LOG" not in str(signals)
        identifiers.append(batch)
        return 2
    result = consume_once(sqs, s3, QUEUE, BUCKET, PREFIX, sender, send=True)
    assert result["messages_acknowledged"] == 1
    assert result["hec_events_sent"] == 2
    assert sqs.deleted == [{"QueueUrl": QUEUE, "ReceiptHandle": "synthetic-receipt"}]
    assert len(identifiers[0]) == 64


def test_sqs_retries_when_audit_cannot_be_forwarded():
    sqs, s3 = FakeSQS(notice()), FakeS3(sample())
    def sender(*_):
        raise SafetyError("splunk_hec_delivery_unconfirmed")
    with pytest.raises(SafetyError, match="splunk_hec_delivery_unconfirmed"):
        consume_once(sqs, s3, QUEUE, BUCKET, PREFIX, sender, send=True)
    assert sqs.deleted == []


def test_sqs_rejects_truncated_audit_files():
    sqs, s3 = FakeSQS(notice()), FakeS3(b"broken")
    with pytest.raises(SafetyError):
        consume_once(sqs, s3, QUEUE, BUCKET, PREFIX, lambda *_: 2, send=True)
    assert sqs.deleted == []


def test_hec_must_accept_every_batch(tmp_path):
    key = tmp_path / "vault-injected"
    key.write_text("synthetic-HEC-key-must-never-appear-in-output")
    records = [AuditSignal(event_id=f"event-{n:08d}", event_action="oauth_access.create",
                           classification="possible_classic_creation") for n in range(120)]
    posted = []
    class GoodClient:
        def __init__(self, **kwargs):
            assert kwargs["follow_redirects"] is False
        def __enter__(self):
            return self
        def __exit__(self, *_):
            return None
        def post(self, url, content, headers):
            assert url == "https://splunk.example.invalid/services/collector/event"
            assert "synthetic-HEC" in headers["Authorization"]
            assert "synthetic-HEC" not in content.decode()
            posted.extend(json.loads(line) for line in content.splitlines())
            return httpx.Response(200, json={"code": 0})
    result = send_hec(records, {"processed": 120}, "a" * 64,
                      "https://splunk.example.invalid/services/collector/event", str(key),
                      client_factory=GoodClient)
    assert result == 121
    assert len(posted) == 121
    assert posted[-1]["event"]["kind"] == "stream_batch_observed"


def test_hec_rejects_vendor_error_without_echoing_response(tmp_path):
    key = tmp_path / "synthetic-key"
    key.write_text("synthetic-HEC-key")
    class BadClient:
        def __init__(self, **kwargs):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *_):
            return None
        def post(self, *_args, **_kwargs):
            return httpx.Response(200, json={"code": 7, "text": "SECRET-NOT-TO-LOG"})
    with pytest.raises(SafetyError, match="delivery_unconfirmed") as exc:
        send_hec([], {"processed": 0}, "a" * 64, "https://splunk.example.invalid/services/collector/event",
                 str(key), client_factory=BadClient)
    assert "SECRET-NOT-TO-LOG" not in str(exc.value)


def test_s3_prefix_must_not_be_empty_or_broad():
    for prefix in ("", "github", "../", "/audit/", "github/../audit/"):
        with pytest.raises(SafetyError, match="approved_s3_prefix_required"):
            object_notices(notice(), BUCKET, prefix)


def test_audit_sqs_cli_dry_run_is_bounded_and_uses_no_real_credentials(monkeypatch, capsys):
    import sys
    from types import SimpleNamespace
    from cpatreaper.audit_sqs import main
    sqs, s3 = FakeSQS(notice()), FakeS3(sample())
    def create(name):
        assert name in {"s3", "sqs"}
        return s3 if name == "s3" else sqs
    monkeypatch.setitem(sys.modules, "boto3", SimpleNamespace(client=create))
    result = main(["--queue-url", QUEUE, "--bucket", BUCKET, "--prefix", PREFIX])
    assert result == 0
    output = json.loads(capsys.readouterr().out)
    assert output["mode"] == "dry_run" and output["messages_acknowledged"] == 0
    assert sqs.deleted == []
    assert "NEVER-LOG" not in str(output)


def test_audit_sqs_cli_rejects_forever_dry_run(capsys):
    from cpatreaper.audit_sqs import main
    result = main(["--queue-url", QUEUE, "--bucket", BUCKET, "--prefix", PREFIX, "--forever"])
    assert result == 1
    assert "continuous_dry_run_not_supported" in capsys.readouterr().out


def test_sqs_cli_rejects_non_aws_or_embedded_credentials(capsys):
    from cpatreaper.audit_sqs import main
    for bad_url in ("http://sqs.us-east-1.amazonaws.com/a/b",
                    "https://evil.example.invalid/a/b",
                    "https://user:password@sqs.us-east-1.amazonaws.com/a/b"):
        assert main(["--queue-url", bad_url, "--bucket", BUCKET, "--prefix", PREFIX]) == 1
    assert "approved_aws_sqs_https_url_required" in capsys.readouterr().out
