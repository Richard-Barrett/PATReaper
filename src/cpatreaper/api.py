"""Authenticated control API and separately HMAC-authenticated inbound events."""
from __future__ import annotations

import hashlib
import json
import re
from contextlib import asynccontextmanager
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import Field
from sqlalchemy import insert, select
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from cpatreaper import __version__, schema as s
from cpatreaper.config import Settings
from cpatreaper.domain import SafetyError, Strict, now
from cpatreaper.lifecycle import RotationObligation
from cpatreaper.engine import submit_baseline
from cpatreaper.security import Authenticator, secret_file, validate_hmac
from cpatreaper.store import Store


class SanitizedErrors:
    """Do not let validation/driver exception text leak request secrets to server logs."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = False

        async def tracked_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, receive, tracked_send)
        except Exception:
            if started:
                raise SafetyError("response_interrupted") from None
            await JSONResponse({"error": "internal_error_see_control_health"}, status_code=500)(scope, receive, send)


class PayloadTooLarge(Exception):
    pass


class BodyLimit:
    def __init__(self, app: ASGIApp, maximum: int = 2 * 1024 * 1024):
        self.app, self.maximum = app, maximum

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        size = 0

        async def limited_receive() -> Message:
            nonlocal size
            message = await receive()
            size += len(message.get("body", b""))
            if size > self.maximum:
                raise PayloadTooLarge
            return message

        try:
            await self.app(scope, limited_receive, send)
        except PayloadTooLarge:
            await JSONResponse({"error": "request_too_large"}, status_code=413)(scope, receive, send)


class ScanRequest(Strict):
    enforce: bool = False


class PolicyRequest(Strict):
    document: dict[str, Any]
    signatures: list[dict[str, str]]


class BaselineRequest(PolicyRequest):
    confirmation: str


class ControlRequest(Strict):
    paused: bool


class Finding(Strict):
    id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,100}$")
    source: str = Field(pattern=r"^[A-Za-z0-9_-]{1,100}$")
    target: str = Field(pattern=r"^[a-f0-9]{64}$")
    owner_id: int = Field(gt=0, strict=True)
    token_id: int = Field(gt=0, strict=True)
    token_type: Literal["classic", "fine_grained"] = "classic"
    classification: str = Field(pattern=r"^confirmed_compromise$")


class RotationEvidenceRequest(Strict):
    evidence: str = Field(min_length=12, max_length=1000)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.load()
    store = Store(settings)
    authentication = Authenticator(settings)

    @asynccontextmanager
    async def lifespan(_: FastAPI):  # type: ignore[no-untyped-def]
        store.check_target()
        yield
        store.close()

    app = FastAPI(title="CPATReaper", version=__version__, docs_url=None, redoc_url=None,
                  openapi_url=None, lifespan=lifespan)
    app.state.store = store
    app.state.authentication = authentication
    app.add_middleware(BodyLimit)
    app.add_middleware(SanitizedErrors)

    def principal(authorization: Annotated[str, Header()] = "") -> tuple[str, set[str]]:
        try:
            return authentication.authenticate(authorization)
        except SafetyError as exc:
            raise HTTPException(401, "authentication_required_or_invalid") from exc

    # FastAPI resolves function annotations in module globals; use dependencies
    # directly on each handler instead of exposing a mutable global alias.

    def require(identity: tuple[str, set[str]], role: str) -> str:
        if role not in identity[1]:
            raise HTTPException(403, "role_required")
        return identity[0]

    @app.exception_handler(SafetyError)
    async def safety_error(_: Request, exc: SafetyError) -> JSONResponse:
        return JSONResponse({"error": str(exc)}, status_code=409)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, __: RequestValidationError) -> JSONResponse:
        return JSONResponse({"error": "request_schema_invalid"}, status_code=422)

    @app.exception_handler(PayloadTooLarge)
    async def too_large(_: Request, __: PayloadTooLarge) -> JSONResponse:
        return JSONResponse({"error": "request_too_large"}, status_code=413)

    @app.exception_handler(Exception)
    async def internal_error(_: Request, __: Exception) -> JSONResponse:
        return JSONResponse({"error": "internal_error_see_control_health"}, status_code=500)

    @app.get("/", response_class=HTMLResponse)
    def index() -> str:
        return """<!doctype html><html lang="en"><meta charset="utf-8"><title>CPATReaper</title>
        <style>body{font:18px system-ui;max-width:850px;margin:64px auto;padding:24px;line-height:1.6}
        code{background:#eee;padding:4px}h1{font-size:44px}</style><h1>CPATReaper</h1>
        <p>Classic PAT governance by default; opt-in fine-grained organization access. Signed approvals. Verified outcomes.</p>
        <p>The service is running. Installation and deployment instructions are in the repository's
        <code>docs/INSTALL.md</code>. This page does not assert enforcement readiness.</p>
        <p>Authenticated control API: <code>/v1/status</code>, <code>/v1/runs</code>,
        <code>/v1/actions</code>, <code>/v1/jobs</code>. OpenAPI: <code>/v1/openapi</code>.</p>
        <p>GitHub webhook: <code>/hooks/github</code>. Do not expose health/metrics outside
        the approved monitoring network. No credentials are stored by this page.</p></html>"""

    @app.get("/healthz")
    def health() -> dict[str, Any]:
        return {"alive": True, "version": __version__}

    @app.get("/readyz")
    def ready() -> JSONResponse:
        try:
            status = store.status()
            return JSONResponse({"ready": status["ready"], "enforcement_healthy": status["enforcement_healthy"]},
                                status_code=200 if status["ready"] else 503)
        except Exception:
            return JSONResponse({"ready": False}, status_code=503)

    @app.get("/metrics", response_class=PlainTextResponse)
    def metrics() -> PlainTextResponse:
        try:
            status = store.status()
            metrics_values = {
                "ready": int(status["ready"]),
                "enforcement_healthy": int(status["enforcement_healthy"]),
                "worker_healthy": int(status["worker_healthy"]),
                "worker_heartbeat_age_seconds": status["worker_heartbeat_age_seconds"] if status["worker_heartbeat_age_seconds"] is not None else -1,
                "scheduled_scan_overdue": int(status["scheduled_scan_overdue"]),
                "last_scheduled_enqueue_age_seconds": status["last_scheduled_enqueue_age_seconds"] if status["last_scheduled_enqueue_age_seconds"] is not None else -1,
                "enforcement_overdue": int(status["enforcement_overdue"]),
                "scan_interval_seconds": status["scan_interval_seconds"],
                "last_enforcement_age_seconds": status["last_enforcement_age_seconds"] if status["last_enforcement_age_seconds"] is not None else -1,
                "pending_notifications": status["pending_notifications"],
                "dead_notifications": status["dead_notifications"],
                "oldest_notification_age_seconds": status["oldest_notification_age_seconds"],
                "unresolved_actions": status["unresolved_actions"],
                "running_job_age_seconds": status["running_job_age_seconds"] if status["running_job_age_seconds"] is not None else 0,
                "job_stuck": int(status["job_stuck"]),
                "rotation_overdue_count": status["rotation_overdue_count"],
                "rotation_pending_review_count": status["rotation_pending_review_count"],
            }
            text = "".join(f"cpatreaper_{key} {value}\n" for key, value in metrics_values.items())
            return PlainTextResponse(text)
        except Exception:
            return PlainTextResponse("cpatreaper_ready 0\n", status_code=503)

    @app.get("/v1/openapi")
    def openapi(identity: tuple[str, set[str]] = Depends(principal)) -> dict[str, Any]:
        require(identity, "viewer")
        return app.openapi()

    @app.get("/v1/status")
    def status(identity: tuple[str, set[str]] = Depends(principal)) -> dict[str, Any]:
        require(identity, "viewer")
        return store.status()

    @app.post("/v1/rotations", status_code=201)
    def register_rotation(payload: RotationObligation,
                          identity: tuple[str, set[str]] = Depends(principal)) -> dict[str, str]:
        subject = require(identity, "operator")
        return {"id": store.register_rotation(payload.model_dump(mode="json"), subject),
                "status": "active"}

    @app.post("/v1/rotations/{identifier}/evidence")
    def rotation_evidence(identifier: str, payload: RotationEvidenceRequest,
                          identity: tuple[str, set[str]] = Depends(principal)) -> dict[str, str]:
        subject = require(identity, "operator")
        store.submit_rotation_evidence(identifier, subject, payload.evidence)
        return {"id": identifier, "status": "pending_review"}

    @app.post("/v1/rotations/{identifier}/verify")
    def rotation_verify(identifier: str,
                        identity: tuple[str, set[str]] = Depends(principal)) -> dict[str, str]:
        subject = require(identity, "cyber")
        store.verify_rotation(identifier, subject)
        return {"id": identifier, "status": "verified"}

    @app.get("/v1/{collection}")
    def listing(collection: str, limit: int = 100, identity: tuple[str, set[str]] = Depends(principal)) -> list[dict[str, Any]]:
        require(identity, "viewer")
        return store.recent(collection, limit)

    @app.post("/v1/scans", status_code=202)
    def enqueue_scan(payload: ScanRequest, identity: tuple[str, set[str]] = Depends(principal)) -> dict[str, str]:
        subject = require(identity, "operator")
        if payload.enforce and not settings.mutations_enabled:
            raise SafetyError("mutations_disabled")
        job = store.enqueue("scan", {"enforce": payload.enforce, "requested_by": subject})
        return {"job_id": job, "status": "queued"}

    @app.post("/v1/policies", status_code=201)
    def import_policy(payload: PolicyRequest, identity: tuple[str, set[str]] = Depends(principal)) -> dict[str, str]:
        require(identity, "cyber")
        return {"digest": store.import_policy(payload.document, payload.signatures)}

    @app.post("/v1/baselines", status_code=202)
    def baseline(payload: BaselineRequest, identity: tuple[str, set[str]] = Depends(principal)) -> dict[str, str]:
        require(identity, "operator")
        job = submit_baseline(settings, store, payload.document, payload.signatures, payload.confirmation)
        return {"job_id": job, "status": "queued"}

    @app.post("/v1/control")
    def control(payload: ControlRequest, identity: tuple[str, set[str]] = Depends(principal)) -> dict[str, bool]:
        subject = require(identity, "operator" if payload.paused else "cyber")
        store.set_state("paused", payload.paused, subject)
        return {"paused": payload.paused}

    def record_delivery(identifier: str, body: bytes, event_type: str,
                        metadata: dict[str, Any], finding: Finding | None = None) -> bool:
        sha = hashlib.sha256(body).hexdigest()
        with store.transaction() as tx:
            previous = tx.execute(select(s.webhooks.c.digest).where(s.webhooks.c.id == identifier)).scalar()
            if previous:
                if previous != sha:
                    raise SafetyError("delivery_id_payload_conflict")
                return False
            tx.execute(insert(s.webhooks).values(id=identifier, digest=sha, event_type=event_type, received_at=now().isoformat()))
            if finding:
                tx.execute(insert(s.findings).values(id=finding.id, owner_id=finding.owner_id, token_id=finding.token_id,
                    token_type=finding.token_type, target=finding.target, source=finding.source,
                    received_at=now().isoformat()))
            store.audit(tx, "inbound_" + event_type, metadata)
        return True

    @app.post("/hooks/github", status_code=202)
    async def github_hook(request: Request) -> dict[str, Any]:
        body = await request.body()
        validate_hmac(body, request.headers.get("x-hub-signature-256", ""), secret_file(settings.webhook_secret_file))
        delivery_id = request.headers.get("x-github-delivery", "")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", delivery_id):
            raise HTTPException(400, "delivery_id_required")
        event_type = request.headers.get("x-github-event", "")
        if event_type not in {"installation", "installation_repositories", "ping"}:
            return {"status": "ignored_event"}
        try:
            payload = json.loads(body)
            installation = payload.get("installation", {}).get("id")
            action = payload.get("action")
        except (ValueError, AttributeError, TypeError) as exc:
            raise HTTPException(400, "invalid_webhook_json") from exc
        trusted = installation in {org.installation_id for org in settings.organizations}
        fresh = record_delivery("github-" + delivery_id, body, event_type,
                                {"installation_id": installation, "action": action, "trusted_installation": trusted})
        if fresh and trusted and action in {"deleted", "suspend"}:
            store.set_state("paused", True, "github-installation-event")
        # Never auto-trust an installation or auto-unpause on an incoming event.
        if fresh and trusted:
            store.enqueue("scan", {"enforce": False, "requested_by": "github-webhook"})
        return {"status": "accepted" if fresh else "duplicate", "trusted_installation": trusted}

    @app.post("/hooks/security-findings", status_code=202)
    async def finding_hook(request: Request) -> dict[str, str]:
        body = await request.body()
        timestamp = request.headers.get("x-cpatreaper-timestamp", "")
        try:
            if abs(now().timestamp() - int(timestamp)) > 300:
                raise ValueError("stale")
        except ValueError as exc:
            raise HTTPException(400, "finding_timestamp_invalid") from exc
        validate_hmac(timestamp.encode() + b"." + body, request.headers.get("x-cpatreaper-signature", ""),
                      secret_file(settings.security_finding_secret_file))
        try:
            finding = Finding.model_validate_json(body)
        except ValueError as exc:
            raise HTTPException(422, "finding_schema_invalid") from exc
        if finding.target != settings.target():
            raise HTTPException(400, "finding_target_mismatch")
        fresh = record_delivery("finding-" + finding.id, body, "security_finding", finding.model_dump(mode="json"), finding)
        if fresh:
            store.enqueue("scan", {"enforce": settings.mutations_enabled, "requested_by": "security-finding"})
        return {"status": "accepted" if fresh else "duplicate"}

    return app
