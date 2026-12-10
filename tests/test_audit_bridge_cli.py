"""No-network contract tests for Cyber's optional S3-to-Splunk forwarding tool."""
from __future__ import annotations

import gzip
import json
import sys

import httpx

from cpatreaper import audit_bridge_cli as bridge


def example(tmp_path):
    file = tmp_path / "audits.json.log.gz"
    records = [{"action": "oauth_access.create", "_document_id": "classic-event-1",
                "programmatic_access_type": "personal_access_token", "actor": "test-user",
                "hashed_token": "SECRET-HASH-OMIT"},
               {"action": "personal_access_token.create", "_document_id": "fg-event-2"}]
    file.write_bytes(gzip.compress("\n".join(json.dumps(x) for x in records).encode()))
    return file


def test_audit_bridge_dry_run_has_no_network(tmp_path, monkeypatch, capsys):
    source = example(tmp_path)
    monkeypatch.setattr(sys, "argv", ["audit-bridge", str(source)])
    assert bridge.main() == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "dry_run" and report["events_sent"] == 0
    assert report["confirmed_classic_creation"] == 1 and report["fine_grained_creation"] == 1


def test_audit_bridge_sends_only_sanitized_signals_and_batch_heartbeat(tmp_path, monkeypatch, capsys):
    source = example(tmp_path)
    keyfile = tmp_path / "approved-hec-token"
    keyfile.write_text("synthetic-secret-material-long-enough")
    seen = []

    class FakeClient:
        def __init__(self, **kwargs):
            assert kwargs["follow_redirects"] is False
            assert kwargs["timeout"] == 20
        def __enter__(self):
            return self
        def __exit__(self, *_):
            return None
        def post(self, url, json, headers):
            assert url == "https://splunk.example.invalid/services/collector/event"
            assert headers["Authorization"].startswith("Splunk ")
            seen.append(json)
            return httpx.Response(200, json={"code": 0})

    monkeypatch.setattr(bridge.httpx, "Client", FakeClient)
    monkeypatch.setattr(sys, "argv", ["audit-bridge", str(source), "--send", "--hec-url",
        "https://splunk.example.invalid/services/collector/event", "--hec-secret-file", str(keyfile)])
    assert bridge.main() == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["status"] == "sent" and summary["events_sent"] == 3
    assert [x["sourcetype"] for x in seen] == [
        "cpatreaper:github:audit", "cpatreaper:github:audit", "cpatreaper:github:audit-bridge"]
    assert seen[-1]["event"]["kind"] == "stream_batch_observed"
    assert "SECRET-HASH-OMIT" not in json.dumps(seen)
    assert keyfile.read_text() not in json.dumps(seen)


def test_audit_bridge_fails_closed_when_hec_rejects(tmp_path, monkeypatch, capsys):
    source = example(tmp_path)
    keyfile = tmp_path / "hec-key"
    keyfile.write_text("synthetic-hec-key-material")

    class RejectClient:
        def __init__(self, **kwargs):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *_):
            return None
        def post(self, url, json, headers):
            return httpx.Response(200, json={"code": 6, "text": "SECRET-DO-NOT-LOG"})

    monkeypatch.setattr(bridge.httpx, "Client", RejectClient)
    monkeypatch.setattr(sys, "argv", ["audit-bridge", str(source), "--send", "--hec-url",
        "https://splunk.example.invalid/services/collector/event", "--hec-secret-file", str(keyfile)])
    assert bridge.main() == 1
    output = capsys.readouterr().out
    assert "splunk_hec_delivery_unconfirmed" in output
    assert "SECRET-DO-NOT-LOG" not in output


def test_audit_bridge_requires_approved_sink(tmp_path, monkeypatch, capsys):
    source = example(tmp_path)
    monkeypatch.setattr(sys, "argv", ["audit-bridge", str(source), "--send"])
    assert bridge.main() == 1
    assert "hec_configuration_required" in capsys.readouterr().out
