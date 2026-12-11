"""Signed approvals, secret-safe events, and verification-only API authentication."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
from pathlib import Path
from typing import Any

import jwt
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from cpatreaper.config import Settings
from cpatreaper.domain import SafetyError, canonical, digest

PREFIX = b"CPATReaper/approval/v1\x00"
SECRET_PATTERN = re.compile(r"(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{8,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")


def secret_file(path: str | None) -> bytes:
    if not path:
        raise SafetyError("secret_path_not_configured")
    try:
        value = Path(path).read_bytes().strip()
    except OSError as exc:
        raise SafetyError("secret_unavailable") from exc
    if not value:
        raise SafetyError("empty_secret")
    return value


def reject_secrets(document: Any) -> None:
    if SECRET_PATTERN.search(canonical(document).decode()):
        raise SafetyError("secret_material_forbidden")


def sign(document: dict[str, Any], key_id: str, path: str) -> dict[str, str]:
    reject_secrets(document)
    key = serialization.load_pem_private_key(secret_file(path), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SafetyError("approval_key_must_be_ed25519")
    return {"key_id": key_id, "digest": digest(document),
            "signature": base64.b64encode(key.sign(PREFIX + canonical(document))).decode()}


def verify(document: dict[str, Any], signatures: list[dict[str, str]], settings: Settings) -> list[str]:
    reject_secrets(document)
    identities: set[str] = set()
    fingerprints: set[str] = set()
    roles: set[str] = set()
    requester = document.get("requested_by")
    requester_identity = requester.strip().casefold() if isinstance(requester, str) else None
    for signature in signatures:
        if set(signature) != {"key_id", "digest", "signature"}:
            raise SafetyError("approval_schema_invalid")
        approver = settings.trusted_approvers.get(signature["key_id"])
        if not approver or signature["digest"] != digest(document):
            raise SafetyError("approval_not_trusted")
        approver_identity = approver.subject.strip().casefold()
        if not approver_identity or approver_identity in identities or approver_identity == requester_identity:
            raise SafetyError("independent_approvers_required")
        try:
            key = serialization.load_pem_public_key(secret_file(approver.public_key_file))
            if not isinstance(key, Ed25519PublicKey):
                raise SafetyError("approval_key_must_be_ed25519")
            fingerprint = hashlib.sha256(key.public_bytes_raw()).hexdigest()
            if fingerprint in fingerprints:
                raise SafetyError("independent_approval_keys_required")
            key.verify(base64.b64decode(signature["signature"], validate=True), PREFIX + canonical(document))
        except (ValueError, InvalidSignature) as exc:
            raise SafetyError("approval_signature_invalid") from exc
        identities.add(approver_identity)
        fingerprints.add(fingerprint)
        roles.add(approver.role)
    if roles != {"cyber", "platform"}:
        raise SafetyError("cyber_and_platform_signatures_required")
    return sorted(identities)


def validate_hmac(body: bytes, signature: str, key: bytes) -> None:
    if len(key) < 32:
        raise SafetyError("hmac_key_too_short")
    expected = "sha256=" + hmac.new(key, body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise SafetyError("signature_invalid")


class Authenticator:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.jwks = jwt.PyJWKClient(settings.oidc_jwks_url, timeout=10) if settings.oidc_jwks_url else None

    def authenticate(self, authorization: str) -> tuple[str, set[str]]:
        if not authorization.startswith("Bearer "):
            raise SafetyError("authentication_required")
        token = authorization.removeprefix("Bearer ")
        if len(token) > 16384:
            raise SafetyError("authentication_invalid")
        if self.settings.deployment == "lab" and self.settings.dev_api_key_file:
            key = secret_file(self.settings.dev_api_key_file).decode()
            if len(key) >= 32 and hmac.compare_digest(key, token):
                # This lab key has no signature authority for policy or baseline approval.
                return "local-lab-operator", {"viewer", "operator"}
        if self.jwks is None:
            raise SafetyError("authentication_invalid")
        try:
            signing_key = self.jwks.get_signing_key_from_jwt(token).key
            claims = jwt.decode(token, signing_key, algorithms=["RS256"],
                audience=self.settings.oidc_audience, issuer=self.settings.oidc_issuer,
                options={"require": ["sub", "iss", "aud", "exp", "iat", "nbf"]}, leeway=30)
        except (jwt.PyJWTError, OSError) as exc:
            raise SafetyError("authentication_invalid") from exc
        subject = claims.get("sub")
        roles = claims.get(self.settings.oidc_roles_claim, [])
        if not isinstance(subject, str) or not subject or not isinstance(roles, list):
            raise SafetyError("authentication_invalid")
        allowed = {role for role in roles if isinstance(role, str) and role in {"viewer", "operator", "cyber"}}
        if allowed & {"operator", "cyber"}:
            allowed.add("viewer")
        return subject, allowed
