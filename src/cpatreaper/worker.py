"""Durable single-executor worker; replicas use a database advisory lock."""
from __future__ import annotations

import signal
import time
from typing import Any

from cpatreaper.config import Settings
from cpatreaper.domain import SafetyError, digest, now
from cpatreaper.engine import scan
from cpatreaper.github import Provider, provider_for
from cpatreaper.notifications import deliver
from cpatreaper.store import Store


def process_job(settings: Settings, store: Store, provider: Provider) -> dict[str, Any] | None:
    job = store.claim_job()
    if not job:
        return None
    try:
        if job["kind"] == "baseline":
            result = scan(settings, store, provider, enforce=True,
                          baseline=job["payload"]["document"], signatures=job["payload"]["signatures"])
        elif job["kind"] == "scan":
            result = scan(settings, store, provider, enforce=bool(job["payload"].get("enforce", False)))
        else:
            raise SafetyError("unknown_job_kind")
        store.finish_job(job["id"], "completed" if result["status"] == "complete" else "failed", result)
        return result
    except Exception as exc:
        error = str(exc) if isinstance(exc, SafetyError) else type(exc).__name__
        store.finish_job(job["id"], "failed", {"error": error})
        return {"status": "failed", "error": error}


def tick(settings: Settings, store: Store, provider: Provider) -> dict[str, Any] | None:
    bucket = int(now().timestamp()) // settings.scan_interval_seconds
    store.enqueue("scan", {"enforce": settings.mutations_enabled, "requested_by": "scheduler"},
                  dedupe_key=digest(["scheduled-scan", settings.target(), bucket]))
    return process_job(settings, store, provider)


def run(settings: Settings, once: bool = False) -> int:
    store = Store(settings)
    provider = provider_for(settings)
    stopped = False

    def stop(_: int, __: Any) -> None:
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        with store.lock("worker"):
            store.check_target()
            store.recover_jobs()
            while not stopped:
                result = tick(settings, store, provider)
                if settings.destinations:
                    deliver(settings, store)
                if once:
                    return 1 if result and result.get("status") != "complete" else 0
                time.sleep(2)
        return 0
    finally:
        provider.close()
        store.close()
