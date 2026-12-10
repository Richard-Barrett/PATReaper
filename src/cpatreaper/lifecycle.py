"""90-day credential rotation tracking; never stores secret values.

A rotation does not become verified until an independent Cyber reviewer accepts
its completion evidence. No claims about external vault state are inferred.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Literal

from pydantic import Field, field_validator, model_validator

from cpatreaper.domain import Strict, instant


class RotationObligation(Strict):
    id: str = Field(pattern=r"^[A-Za-z0-9_-]{4,80}$")
    token_reference: str = Field(pattern=r"^(github-token-id:[1-9][0-9]*|approved-reference:[A-Za-z0-9_-]{3,70})$")
    token_type: Literal["classic", "fine_grained", "scim"]
    purpose: Literal["provisioning", "migration", "discovery"]
    owner_subject: str = Field(min_length=3, max_length=200)
    change_ticket: str = Field(min_length=3, max_length=200)
    issued_at: datetime
    due_at: datetime

    @field_validator("issued_at", "due_at")
    @classmethod
    def timezone_required(cls, value: datetime) -> datetime:
        return instant(value)

    @model_validator(mode="after")
    def deadline(self) -> RotationObligation:
        if not timedelta(0) < self.due_at - self.issued_at <= timedelta(days=90):
            raise ValueError("rotation_due_within_ninety_days")
        if self.token_type == "scim" and self.purpose != "provisioning":
            raise ValueError("scim_must_be_provisioning")
        if any(x in self.change_ticket.upper() for x in ("TBD", "REPLACE")):
            raise ValueError("confirmed_change_ticket_required")
        return self


def reminder_stage(seconds_remaining: float) -> int:
    """Emit only the most relevant stage on first observation; never flood old stages."""
    if seconds_remaining <= 0:
        return 5
    if seconds_remaining <= 86400:
        return 4
    if seconds_remaining <= 5 * 86400:
        return 3
    if seconds_remaining <= 15 * 86400:
        return 2
    if seconds_remaining <= 30 * 86400:
        return 1
    return 0
