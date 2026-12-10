"""All trust and API destinations come from operator-controlled configuration."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, field_validator, model_validator

from cpatreaper.domain import SafetyError, Strict, digest


def https(value: str) -> str:
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or "\\" in value or "\n" in value or "\r" in value):
        raise ValueError("trusted_https_url_required")
    return value.rstrip("/")


class Organization(Strict):
    slug: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9-]{0,99}$")
    installation_id: int = Field(gt=0)


class Approver(Strict):
    subject: str = Field(min_length=1)
    role: Literal["cyber", "platform"]
    public_key_file: str


class Destination(Strict):
    name: str = Field(pattern=r"^[a-z0-9_-]{1,64}$")
    kind: Literal["signed_webhook", "splunk_hec"]
    url: str
    secret_file: str

    _https = field_validator("url")(https)


class OperationsOwners(Strict):
    """Configured escalation identities are NOT proof the people accepted ownership."""

    primary_subject: str = Field(min_length=3, max_length=200)
    secondary_subject: str = Field(min_length=3, max_length=200)
    runbook_url: str

    _https = field_validator("runbook_url")(https)

    @model_validator(mode="after")
    def independent_owners(self) -> OperationsOwners:
        if (self.primary_subject.strip().casefold() == self.secondary_subject.strip().casefold()
                or any("REPLACE" in value.upper() or "TBD" in value.upper()
                       for value in (self.primary_subject, self.secondary_subject))):
            raise ValueError("distinct_confirmed_owners_required")
        return self


class Settings(Strict):
    environment: str = Field(pattern=r"^[A-Za-z0-9_-]{1,80}$")
    deployment: Literal["lab", "production"] = "lab"
    mode: Literal["demo", "cloud_saml", "ghes"] = "demo"
    token_types: tuple[Literal["classic", "fine_grained"], ...] = ("classic",)
    enterprise: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9-]{0,99}$")
    api_base: str = "https://api.github.com"
    api_version: str = "2026-03-10"
    ca_bundle_file: str | None = None
    app_id: str | None = None
    app_key_file: str | None = None
    webhook_secret_file: str | None = None
    organizations: tuple[Organization, ...] = ()
    ghes_admin_token_file: str | None = None
    ghes_admin_token_id: int | None = Field(default=None, gt=0)
    database_url_env: str = "CPATREAPER_DATABASE_URL"
    database_url_file: str | None = None
    dev_sqlite_url: str | None = None
    demo_fixture: str = ".local/credentials.json"
    trusted_approvers: dict[str, Approver] = Field(default_factory=dict)
    mutations_enabled: bool = False
    protected_token_ids: tuple[int, ...] = ()
    protected_fine_grained_token_ids: tuple[int, ...] = ()
    scan_interval_seconds: int = Field(default=300, ge=30, le=86400)
    # UTC epoch-aligned schedule: 43200 seconds fires at 00:00 and 12:00 UTC.
    schedule_offset_seconds: int = Field(default=0, ge=0, le=86399)
    scheduled_scan_grace_seconds: int = Field(default=900, ge=60, le=3600)
    heartbeat_interval_seconds: int = Field(default=30, ge=5, le=120)
    heartbeat_timeout_seconds: int = Field(default=180, ge=30, le=900)
    operations_owners: OperationsOwners | None = None
    max_inventory_age_seconds: int = Field(default=300, ge=10, le=900)
    max_revocations: int = Field(default=25, ge=1, le=10000)
    max_revocation_fraction: float = Field(default=0.1, gt=0, le=1)
    max_baseline_revocations: int = Field(default=2000, ge=1, le=10000)
    max_execution_seconds: int = Field(default=7200, ge=60, le=14400)
    mutation_interval_seconds: float = Field(default=1.0, ge=0, le=30)
    min_rate_remaining: int = Field(default=100, ge=0)
    max_pages: int = Field(default=1000, ge=1, le=10000)
    read_retries: int = Field(default=2, ge=0, le=5)
    max_retry_wait: int = Field(default=30, ge=1, le=120)
    destinations: tuple[Destination, ...] = ()
    notification_max_attempts: int = Field(default=12, ge=1, le=50)
    notification_max_age_seconds: int = Field(default=900, ge=60)
    oidc_issuer: str | None = None
    oidc_audience: str | None = None
    oidc_jwks_url: str | None = None
    oidc_roles_claim: str = "roles"
    dev_api_key_file: str | None = None
    security_finding_secret_file: str | None = None
    release_evidence_file: str | None = None
    release_signatures_file: str | None = None
    cyber_risk_808_evidence_file: str | None = None
    cyber_risk_808_signatures_file: str | None = None

    _https = field_validator("api_base")(https)

    @field_validator("oidc_issuer", "oidc_jwks_url")
    @classmethod
    def optional_https(cls, value: str | None) -> str | None:
        return https(value) if value else None

    @model_validator(mode="after")
    def validate_settings(self) -> Settings:
        if self.schedule_offset_seconds >= self.scan_interval_seconds:
            raise ValueError("schedule_offset_must_be_less_than_interval")
        if self.heartbeat_timeout_seconds < self.heartbeat_interval_seconds * 2:
            raise ValueError("heartbeat_timeout_too_short")
        if not self.token_types or len(set(self.token_types)) != len(self.token_types):
            raise ValueError("token_types_must_be_unique_and_nonempty")
        if self.mode == "ghes" and "fine_grained" in self.token_types:
            raise ValueError("fine_grained_inventory_not_supported_by_ghes_adapter")
        if any(token_id <= 0 for token_id in self.protected_fine_grained_token_ids):
            raise ValueError("invalid_protected_fine_grained_token_id")
        parsed = urlsplit(self.api_base)
        if self.mode == "cloud_saml":
            cloud_host = parsed.hostname == "api.github.com" or (
                str(parsed.hostname).startswith("api.") and str(parsed.hostname).endswith(".ghe.com"))
            if not cloud_host or parsed.path:
                raise ValueError("cloud_api_host_required")
            if not self.organizations or not self.app_id or not self.app_key_file:
                raise ValueError("cloud_app_and_installations_required")
        if self.mode == "ghes":
            if parsed.path != "/api/v3" or not self.ghes_admin_token_file or not self.ghes_admin_token_id:
                raise ValueError("ghes_requires_api_v3_and_explicit_admin_credential")
        if len({item.slug.lower() for item in self.organizations}) != len(self.organizations):
            raise ValueError("duplicate_organization")
        if len({item.name for item in self.destinations}) != len(self.destinations):
            raise ValueError("duplicate_destination")
        if self.deployment == "production":
            if self.mode == "demo" or self.dev_sqlite_url or self.dev_api_key_file:
                raise ValueError("development_features_forbidden_in_production")
            if not all((self.oidc_issuer, self.oidc_audience, self.oidc_jwks_url)):
                raise ValueError("production_oidc_required")
            if self.mutations_enabled and self.scan_interval_seconds != 43200:
                raise ValueError("cyber_risk_808_requires_twelve_hour_schedule")
            if self.mutations_enabled and not all((self.cyber_risk_808_evidence_file,
                                                   self.cyber_risk_808_signatures_file)):
                raise ValueError("cyber_risk_808_signed_evidence_required")
            if self.mutations_enabled and self.operations_owners is None:
                raise ValueError("confirmed_primary_and_secondary_owners_required")
            if self.mutations_enabled and not all((self.release_evidence_file, self.release_signatures_file)):
                raise ValueError("production_release_evidence_required")
        if any((self.oidc_issuer, self.oidc_audience, self.oidc_jwks_url)) and not all(
            (self.oidc_issuer, self.oidc_audience, self.oidc_jwks_url)
        ):
            raise ValueError("complete_oidc_configuration_required")
        return self

    def target(self) -> str:
        binding = {"environment": self.environment, "mode": self.mode, "api_base": self.api_base,
                   "enterprise": self.enterprise,
                   "organizations": sorted(org.slug.lower() for org in self.organizations)}
        if self.token_types != ("classic",):
            binding["token_types"] = sorted(self.token_types)
        return digest(binding)

    def safety_binding(self) -> str:
        binding = {"installations": sorted((org.slug.lower(), org.installation_id) for org in self.organizations),
                   "protected_token_ids": sorted(self.protected_token_ids),
                   "ghes_admin_token_id": self.ghes_admin_token_id}
        if self.token_types != ("classic",) or self.protected_fine_grained_token_ids:
            binding["token_types"] = sorted(self.token_types)
            binding["protected_fine_grained_token_ids"] = sorted(self.protected_fine_grained_token_ids)
        return digest(binding)

    def database_url(self) -> str:
        url = os.environ.get(self.database_url_env)
        url_file = os.environ.get("CPATREAPER_DATABASE_URL_FILE") or self.database_url_file
        if not url and url_file:
            url = Path(url_file).read_text().strip()
        url = url or self.dev_sqlite_url
        if not url:
            raise SafetyError("database_url_missing")
        if self.deployment == "production" and not url.startswith("postgresql+psycopg://"):
            raise SafetyError("production_postgresql_required")
        return url

    def is_protected(self, token_id: int, token_type: Literal["classic", "fine_grained"] = "classic") -> bool:
        if token_type == "fine_grained":
            return token_id in self.protected_fine_grained_token_ids
        return token_id in self.protected_token_ids or token_id == self.ghes_admin_token_id

    @classmethod
    def load(cls, path: str | None = None) -> Settings:
        return cls.model_validate_json(Path(path or os.environ.get("CPATREAPER_CONFIG", "config.json")).read_text())
