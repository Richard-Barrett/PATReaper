"""Validated, non-secret domain records and a pure authorization policy."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class SafetyError(RuntimeError):
    """Only stable codes may be used as messages; never provider response bodies."""


def now() -> datetime:
    return datetime.now(timezone.utc)


def instant(value: str | datetime) -> datetime:
    result = datetime.fromisoformat(value.replace("Z", "+00:00")) if isinstance(value, str) else value
    if result.tzinfo is None:
        raise ValueError("timezone_required")
    return result.astimezone(timezone.utc)


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Credential(Strict):
    """A PAT ID is NOT its SAML authorization ID. Never retain raw token fields."""

    organization: str
    credential_id: int = Field(gt=0, strict=True)
    token_id: int = Field(gt=0, strict=True)
    owner_id: int = Field(gt=0, strict=True)
    login: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$")
    scopes: tuple[str, ...] | None
    expires_at: datetime | None
    effect: Literal["remove_organization_sso", "remove_organization_fine_grained", "delete_pat", "simulation"]
    token_type: Literal["classic", "fine_grained"] = "classic"

    @field_validator("scopes")
    @classmethod
    def normalized_scopes(cls, value: tuple[str, ...] | None) -> tuple[str, ...] | None:
        return tuple(sorted(set(value))) if value is not None else None

    @field_validator("expires_at")
    @classmethod
    def aware_expiry(cls, value: datetime | None) -> datetime | None:
        return instant(value) if value is not None else None

    def identity(self) -> str:
        core = [self.organization.lower(), self.credential_id, self.token_id, self.owner_id]
        # Preserve existing classic identities while isolating fine-grained IDs.
        return digest(core if self.token_type == "classic" else [self.token_type, *core])


class ExceptionGrant(Strict):
    id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,100}$")
    owner_id: int = Field(gt=0, strict=True)
    organization: str = Field(min_length=1, max_length=100)
    token_id: int | None = Field(default=None, gt=0, strict=True)
    token_type: Literal["classic", "fine_grained"] = "classic"
    user_wide: bool = False
    max_tokens: int = Field(default=1, ge=1, le=20)
    scopes: tuple[str, ...]
    purpose: Literal["discovery", "migration", "provisioning"]
    starts_at: datetime
    ends_at: datetime
    ticket: str = Field(min_length=1, max_length=200)
    accountable_owner: str = Field(min_length=1, max_length=200)
    enterprise_justification: str | None = Field(default=None, min_length=20, max_length=2000)

    @field_validator("starts_at", "ends_at")
    @classmethod
    def aware_dates(cls, value: datetime) -> datetime:
        return instant(value)

    @model_validator(mode="after")
    def validate_bounds(self) -> ExceptionGrant:
        if self.user_wide != (self.token_id is None):
            raise ValueError("choose_exact_token_or_explicit_user_wide")
        if not timedelta(0) < self.ends_at - self.starts_at <= timedelta(days=90):
            raise ValueError("exception_must_be_time_bound_at_most_90_days")
        if set(self.scopes) & {"delete_repo", "write:packages", "delete:packages"}:
            raise ValueError("prohibited_destructive_scopes")
        if any("enterprise" in scope or scope == "admin:business" for scope in self.scopes):
            if not self.enterprise_justification:
                raise ValueError("enterprise_scope_requires_justification")
        return self


class Policy(Strict):
    kind: Literal["cpatreaper-policy"] = "cpatreaper-policy"
    version: int = Field(gt=0)
    target: str = Field(pattern=r"^[a-f0-9]{64}$")
    requested_by: str = Field(min_length=1, max_length=200)
    starts_at: datetime
    ends_at: datetime
    migration_go_live: datetime | None = None
    migration_end: datetime | None = None
    exceptions: tuple[ExceptionGrant, ...] = ()

    @field_validator("starts_at", "ends_at", "migration_go_live", "migration_end")
    @classmethod
    def aware_dates(cls, value: datetime | None) -> datetime | None:
        return instant(value) if value is not None else None

    @model_validator(mode="after")
    def validate_window(self) -> Policy:
        if not timedelta(0) < self.ends_at - self.starts_at <= timedelta(days=90):
            raise ValueError("policy_window_at_most_90_days")
        if len({item.id for item in self.exceptions}) != len(self.exceptions):
            raise ValueError("duplicate_exception_id")
        for item in self.exceptions:
            if item.starts_at < self.starts_at or item.ends_at > self.ends_at:
                raise ValueError("exception_outside_policy_window")
            if item.purpose in {"migration", "discovery"}:
                if self.migration_go_live is None or self.migration_end is None:
                    raise ValueError("migration_dates_required")
                if self.migration_end < self.migration_go_live:
                    raise ValueError("migration_end_precedes_go_live")
                cutoff = min(self.migration_end, self.migration_go_live + timedelta(days=90))
                if item.ends_at > cutoff:
                    raise ValueError("exception_exceeds_migration_acceptance")
        return self

    def validate_target(self, target: str, at: datetime) -> None:
        if self.target != target:
            raise SafetyError("policy_target_mismatch")
        if not self.starts_at <= at < self.ends_at:
            raise SafetyError("policy_not_current")


class Decision(Strict):
    action: Literal["keep", "revoke", "hold"]
    reason: str
    exception_id: str | None = None


def evaluate(
    credential: Credential,
    policy: Policy,
    at: datetime,
    inventory: list[Credential],
    compromised: bool = False,
    protected: bool = False,
    baseline: bool = False,
) -> Decision:
    """Unknown metadata is never counted as compliant; protection is a visible hold."""
    if compromised:
        return Decision(action="hold" if protected else "revoke", reason="confirmed_compromise")
    if baseline:
        return Decision(action="hold" if protected else "revoke", reason="approved_baseline_reset")
    matching = [grant for grant in policy.exceptions
                if grant.token_type == credential.token_type
                and grant.owner_id == credential.owner_id
                and grant.organization.lower() == credential.organization.lower()
                and (grant.user_wide or grant.token_id == credential.token_id)]
    exact = [grant for grant in matching if grant.token_id is not None]
    applicable = exact or matching
    active = [grant for grant in applicable if grant.starts_at <= at < grant.ends_at]
    result = Decision(action="revoke", reason="exception_expired_or_missing")
    for grant in active:
        if credential.scopes is None or credential.expires_at is None:
            result = Decision(action="hold", reason="approved_token_metadata_unproven", exception_id=grant.id)
            continue
        if credential.expires_at <= at:
            result = Decision(action="revoke", reason="token_expired")
            continue
        if not set(credential.scopes) <= set(grant.scopes):
            result = Decision(action="revoke", reason="scope_not_approved")
            continue
        if credential.expires_at > grant.ends_at:
            result = Decision(action="revoke", reason="token_outlives_exception")
            continue
        owner_tokens = {item.token_id for item in inventory
                        if item.token_type == grant.token_type
                        and item.owner_id == grant.owner_id
                        and item.organization.lower() == grant.organization.lower()}
        if grant.user_wide and len(owner_tokens) > grant.max_tokens:
            # Do not arbitrarily choose which tokens to preserve.
            result = Decision(action="hold", reason="owner_token_limit_requires_selection", exception_id=grant.id)
            continue
        return Decision(action="keep", reason="approved", exception_id=grant.id)
    if protected and result.action == "revoke":
        return Decision(action="hold", reason="protected_credential_requires_cutover")
    return result


class BaselinePlan(Strict):
    kind: Literal["cpatreaper-baseline"] = "cpatreaper-baseline"
    safety_binding: str = Field(pattern=r"^[a-f0-9]{64}$")
    target: str
    requested_by: str = Field(min_length=1)
    policy_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    created_at: datetime
    expires_at: datetime
    change_ticket: str = Field(min_length=1)
    dependency_evidence: str = Field(min_length=1)
    credentials: tuple[Credential, ...]
    impact: Literal["ALL_VISIBLE_CLASSIC_TOKENS_EXCEPT_PROTECTED"] = "ALL_VISIBLE_CLASSIC_TOKENS_EXCEPT_PROTECTED"

    @field_validator("created_at", "expires_at")
    @classmethod
    def aware_dates(cls, value: datetime) -> datetime:
        return instant(value)

    @model_validator(mode="after")
    def validate_ttl(self) -> BaselinePlan:
        if not timedelta(0) < self.expires_at - self.created_at <= timedelta(minutes=15):
            raise ValueError("baseline_ttl_at_most_15_minutes")
        ids = [credential.identity() for credential in self.credentials]
        if len(set(ids)) != len(ids):
            raise ValueError("duplicate_baseline_credential")
        return self
