"""Independent at-least-once delivery; HTTP acceptance is not a human receipt."""
from __future__ import annotations

import hashlib
import hmac
from datetime import timedelta
from typing import Any

import httpx
from sqlalchemy import select, update

from cpatreaper import schema as s
from cpatreaper.config import Settings
from cpatreaper.domain import SafetyError, canonical, now
from cpatreaper.github import tls_client
from cpatreaper.security import secret_file
from cpatreaper.store import Store


def deliver(settings: Settings, store: Store, client: httpx.Client | None = None, limit: int = 100) -> dict[str, int]:
    owned = client is None
    client = client or tls_client(settings, timeout=15)
    sent = failed = 0
    destinations = {destination.name: destination for destination in settings.destinations}
    try:
        with store.lock("notifications"):
            with store.engine.connect() as tx:
                batch = [dict(row) for row in tx.execute(select(s.outbox).where(
                    s.outbox.c.state == "pending", s.outbox.c.available_at <= now().isoformat())
                    .order_by(s.outbox.c.created_at).limit(limit)).mappings()]
            for row in batch:
                destination = destinations.get(row["destination"])
                error = None
                try:
                    if destination is None:
                        error = "destination_removed_requires_review"
                    else:
                        key = secret_file(destination.secret_file)
                        headers = {"Content-Type": "application/json", "X-CPATReaper-Event-ID": row["event_id"]}
                        if destination.kind == "signed_webhook":
                            if len(key) < 32:
                                raise SafetyError("notification_hmac_key_too_short")
                            timestamp = str(int(now().timestamp()))
                            body = canonical(row["payload"])
                            headers["X-CPATReaper-Timestamp"] = timestamp
                            headers["X-CPATReaper-Signature"] = "sha256=" + hmac.new(
                                key, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
                        else:
                            body = canonical({"event": row["payload"], "source": "cpatreaper", "sourcetype": "_json"})
                            headers["Authorization"] = "Splunk " + key.decode()
                        response = client.post(destination.url, content=body, headers=headers)
                        if not 200 <= response.status_code < 300:
                            error = "delivery_http_" + str(response.status_code)
                        elif destination.kind == "splunk_hec":
                            if response.json().get("code") != 0:
                                error = "splunk_hec_rejected"
                except Exception as exc:
                    error = "delivery_" + type(exc).__name__
                attempts = row["attempts"] + 1
                with store.transaction() as tx:
                    values: dict[str, Any] = {"attempts": attempts, "last_error": error}
                    if error:
                        failed += 1
                        values["state"] = "dead" if attempts >= settings.notification_max_attempts else "pending"
                        values["available_at"] = (now() + timedelta(seconds=min(3600, 2 ** min(attempts, 11)))).isoformat()
                    else:
                        sent += 1
                        values.update(state="delivered", delivered_at=now().isoformat())
                    tx.execute(update(s.outbox).where(s.outbox.c.id == row["id"]).values(**values))
                    store.audit(tx, "delivery_failed" if error else "delivery_accepted",
                        {"event_id": row["event_id"], "destination": row["destination"], "error": error}, notify=False)
        return {"delivered": sent, "failed": failed}
    finally:
        if owned:
            client.close()
