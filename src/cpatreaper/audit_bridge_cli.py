#!/usr/bin/env python3
"""Optional S3-file-to-Splunk bridge. Defaults to local classification only.

Cyber must deliver the approved GitHub audit S3 objects to this process and
configure retries, independent stream monitoring, and HEC deduplication.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import httpx

from cpatreaper.audit_stream import summarize
from cpatreaper.config import https
from cpatreaper.domain import SafetyError
from cpatreaper.security import secret_file


def main() -> int:
    parser = argparse.ArgumentParser(description="Classify GitHub audit S3 files; optional Splunk HEC delivery")
    parser.add_argument("source", type=Path)
    parser.add_argument("--send", action="store_true", help="Explicitly send normalized, non-secret records to Splunk")
    parser.add_argument("--hec-url", help="Approved HTTPS Splunk HEC /services/collector/event URL")
    parser.add_argument("--hec-secret-file", help="Approved vault-injected HEC secret file")
    parser.add_argument("--ca-bundle", help="Approved corporate CA bundle")
    args = parser.parse_args()
    try:
        signals, counts = summarize(args.source)
        if args.send:
            if not args.hec_url or not args.hec_secret_file:
                raise SafetyError("hec_configuration_required")
            url = https(args.hec_url)
            if not url.endswith("/services/collector/event"):
                raise SafetyError("expected_splunk_hec_event_endpoint")
            key = secret_file(args.hec_secret_file)
            # Never send source files, raw PATs, hashed_token, or bearer credentials.
            with httpx.Client(verify=args.ca_bundle or True, timeout=20, follow_redirects=False) as client:
                events = [{"event": signal.model_dump(mode="json"),
                           "source": "github-enterprise-audit-s3", "sourcetype": "cpatreaper:github:audit"}
                          for signal in signals]
                # A heartbeat for EVERY processed S3 object makes ingestion
                # observable even when no PAT was created in that object.
                events.append({"event": {"kind": "stream_batch_observed", "counts": counts,
                    "batch_id": hashlib.sha256(args.source.read_bytes()).hexdigest()},
                    "source": "github-enterprise-audit-s3", "sourcetype": "cpatreaper:github:audit-bridge"})
                for event in events:
                    response = client.post(url, json=event,
                        headers={"Authorization": "Splunk " + key.decode()})
                    if response.status_code != 200 or response.json().get("code") != 0:
                        raise SafetyError("splunk_hec_delivery_unconfirmed")
        print(json.dumps({"status": "sent" if args.send else "dry_run", **counts,
                          "events_sent": len(signals) + 1 if args.send else 0}, sort_keys=True))
        return 0
    except Exception as exc:
        print(json.dumps({"status": "failed", "error": str(exc) if isinstance(exc, SafetyError)
                          else type(exc).__name__}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
