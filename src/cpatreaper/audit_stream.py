"""Conservative classification of GitHub's streamed audit events.

This module does NOT claim that every classic PAT creation is emitted by GitHub.
It distinguishes the fine-grained `personal_access_token.create` event from
`oauth_access.create`, which can describe a classic PAT or another OAuth token.
A creation is 'confirmed classic' ONLY with an explicit type indicator.
"""
from __future__ import annotations

import gzip
import io
import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Literal

from pydantic import Field

from cpatreaper.domain import SafetyError, Strict, digest

MAX_COMPRESSED_BYTES = 16 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 48 * 1024 * 1024
MAX_EVENTS = 100000

# Only explicit source field values accepted; never infer classic from the
# misleading `personal_access_token.create` name (fine-grained in GitHub docs).
CLASSIC_TYPES = frozenset({
    "personal_access_token", "personal_access_token_classic", "classic_personal_access_token",
    "classic_pat", "pat_v1",
})
# Do not suppress a potentially relevant oauth_access.create event merely because
# GitHub calls classic PATs an OAuth access credential in some contexts.
FINE_GRAINED_TYPES = frozenset({"fine_grained_pat", "fine_grained_personal_access_token",
                               "personal_access_token_fine_grained"})


class AuditSignal(Strict):
    event_id: str = Field(min_length=8, max_length=128)
    event_action: Literal["oauth_access.create", "personal_access_token.create"]
    classification: Literal["confirmed_classic_creation", "possible_classic_creation", "fine_grained_creation"]
    actor: str | None = None
    owner_id: int | None = None
    organization: str | None = None
    token_id: int | None = None
    observed_at: str | None = None
    # No raw PAT, hashed token, OAuth credentials, user agent, or full source payload.


def classify(record: dict[str, Any]) -> AuditSignal | None:
    action = record.get("action")
    if action not in {"oauth_access.create", "personal_access_token.create"}:
        return None
    kind = record.get("programmatic_access_type")
    normalized_type = kind.lower().replace("-", "_").replace(" ", "_") if isinstance(kind, str) else ""
    if action == "personal_access_token.create":
        classification = "fine_grained_creation"
    elif normalized_type in CLASSIC_TYPES:
        classification = "confirmed_classic_creation"
    elif normalized_type in FINE_GRAINED_TYPES:
        return None
    else:
        classification = "possible_classic_creation"

    raw_id = record.get("_document_id")
    event_id = str(raw_id) if isinstance(raw_id, (str, int)) and 8 <= len(str(raw_id)) <= 128 else digest(record)
    def number(value: Any) -> int | None:
        if isinstance(value, bool):
            return None
        if isinstance(value, int) and value > 0:
            return value
        if isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,18}", value):
            return int(value)
        return None
    def clean(value: Any) -> str | None:
        return value[:150] if isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_./-]{1,150}", value) else None
    timestamp = record.get("@timestamp", record.get("created_at"))
    return AuditSignal(event_id=event_id, event_action=action, classification=classification,
                       actor=clean(record.get("actor")), owner_id=number(record.get("actor_id")),
                       organization=clean(record.get("org")), token_id=number(record.get("token_id")),
                       observed_at=str(timestamp)[:40] if isinstance(timestamp, (int, float, str)) else None)


def parse_audit_file(path: Path) -> Iterator[dict[str, Any]]:
    """Read bounded GitHub S3 JSON/JSONL audit stream files, including gzip."""
    try:
        if path.stat().st_size > MAX_COMPRESSED_BYTES:
            raise SafetyError("audit_file_too_large")
        yield from parse_audit_bytes(path.read_bytes())
    except OSError as exc:
        raise SafetyError("audit_file_unreadable") from exc


def parse_audit_bytes(contents: bytes) -> Iterator[dict[str, Any]]:
    """Parse a bounded S3 object in memory without writing raw audit events to disk."""
    if len(contents) > MAX_COMPRESSED_BYTES:
        raise SafetyError("audit_file_too_large")
    try:
        if contents.startswith(b"\x1f\x8b"):
            with gzip.GzipFile(fileobj=io.BytesIO(contents)) as stream:
                contents = stream.read(MAX_UNCOMPRESSED_BYTES + 1)
        if len(contents) > MAX_UNCOMPRESSED_BYTES:
            raise SafetyError("audit_file_uncompressed_limit_exceeded")
        decoded = contents.decode("utf-8")
    except (OSError, UnicodeError, EOFError, gzip.BadGzipFile) as exc:
        raise SafetyError("audit_file_unreadable") from exc
    if not decoded.strip():
        raise SafetyError("audit_file_empty")
    try:
        parsed = json.loads(decoded)
    except json.JSONDecodeError:
        # GitHub streams are often newline-delimited JSON.
        records = []
        for line in decoded.splitlines():
            if line.strip():
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    raise SafetyError("audit_event_json_invalid") from exc
                if len(records) > MAX_EVENTS:
                    raise SafetyError("audit_file_event_limit_exceeded")
    else:
        if isinstance(parsed, dict) and isinstance(parsed.get("events"), list):
            records = parsed["events"]
        else:
            records = parsed if isinstance(parsed, list) else [parsed]
    if len(records) > MAX_EVENTS or not records:
        raise SafetyError("audit_file_event_count_invalid")
    for record in records:
        if not isinstance(record, dict):
            raise SafetyError("audit_event_schema_invalid")
        yield record


def summarize(path: Path) -> tuple[list[AuditSignal], dict[str, int]]:
    return summarize_records(parse_audit_file(path))


def summarize_bytes(raw: bytes) -> tuple[list[AuditSignal], dict[str, int]]:
    """Classify in-memory bytes retrieved by an allowlisted S3/SQS consumer."""
    return summarize_records(parse_audit_bytes(raw))


def summarize_records(records: Iterator[dict[str, Any]]) -> tuple[list[AuditSignal], dict[str, int]]:
    signals = []
    counts = {"processed": 0, "confirmed_classic_creation": 0,
              "possible_classic_creation": 0, "fine_grained_creation": 0}
    seen: set[str] = set()
    for record in records:
        counts["processed"] += 1
        signal = classify(record)
        if signal is not None and signal.event_id not in seen:
            seen.add(signal.event_id)
            signals.append(signal)
            counts[signal.classification] += 1
    return signals, counts
