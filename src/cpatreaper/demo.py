"""Generate a disposable offline lab. These signing keys are never production keys."""
from __future__ import annotations

import json
import os
import secrets
from datetime import timedelta
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cpatreaper.config import Settings
from cpatreaper.domain import Credential, now
from cpatreaper.security import sign
from cpatreaper.store import Store


def write_private(path: Path, value: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(value)


def initialize(directory: Path) -> dict[str, Any]:
    directory.mkdir(parents=True, exist_ok=False, mode=0o700)
    trusted = {}
    keys = {}
    for role in ("cyber", "platform"):
        key = Ed25519PrivateKey.generate()
        private = directory / (role + ".pem")
        public = directory / (role + ".pub")
        write_private(private, key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo))
        trusted[role] = {"subject": "lab-" + role, "role": role, "public_key_file": str(public)}
        keys[role] = str(private)
    for name in ("api-key", "webhook-secret", "finding-secret", "db-password"):
        write_private(directory / name, secrets.token_urlsafe(40).encode())
    password = (directory / "db-password").read_text()
    write_private(directory / "database-url", f"postgresql+psycopg://cpatreaper:{password}@postgres:5432/cpatreaper".encode())
    settings = Settings.model_validate({"environment": "offline-lab", "enterprise": "demo-enterprise", "mode": "demo",
        "dev_sqlite_url": "sqlite:///" + str(directory / "cpatreaper.db"),
        "demo_fixture": str(directory / "credentials.json"), "trusted_approvers": trusted,
        "dev_api_key_file": str(directory / "api-key"), "webhook_secret_file": str(directory / "webhook-secret"),
        "security_finding_secret_file": str(directory / "finding-secret"), "max_revocation_fraction": 1.0})
    config_path = directory / "config.json"
    config_path.write_text(settings.model_dump_json(indent=2) + "\n")
    created = now()
    credentials = [Credential(organization="demo-enterprise", credential_id=identifier, token_id=identifier,
        owner_id=owner, login=login, scopes=("repo",), expires_at=created + timedelta(hours=12), effect="simulation")
        for identifier, owner, login in ((1001, 100, "approved-user"), (2002, 200, "unapproved-user"))]
    Path(settings.demo_fixture).write_text(json.dumps([item.model_dump(mode="json") for item in credentials], indent=2) + "\n")
    document = {"kind": "cpatreaper-policy", "version": 1, "target": settings.target(), "requested_by": "lab-requester",
        "starts_at": (created - timedelta(minutes=1)).isoformat(), "ends_at": (created + timedelta(days=1)).isoformat(),
        "migration_go_live": created.isoformat(), "migration_end": (created + timedelta(days=7)).isoformat(),
        "exceptions": [{"id": "approved-migration", "owner_id": 100, "organization": "demo-enterprise",
            "token_id": 1001, "scopes": ["repo"], "purpose": "migration", "starts_at": created.isoformat(),
            "ends_at": (created + timedelta(days=1)).isoformat(), "ticket": "LAB-ONLY", "accountable_owner": "lab-owner"}]}
    signatures = [sign(document, role, path) for role, path in keys.items()]
    (directory / "policy.json").write_text(json.dumps(document, indent=2) + "\n")
    (directory / "signatures.json").write_text(json.dumps(signatures, indent=2) + "\n")
    store = Store(settings)
    try:
        store.migrate()
        store.import_policy(document, signatures)
    finally:
        store.close()
    return {"config": str(config_path), "status": "offline_demo_initialized", "github_requests": 0,
            "warning": "All generated keys and approvals are disposable lab identities."}
