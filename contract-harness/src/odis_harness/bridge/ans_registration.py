"""The ANS projection of a trusted ODIS Agent Registration Record (proposal #46)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal
from uuid import UUID  # noqa: TC003 - Pydantic resolves the field type at runtime.

from pydantic import AliasPath, AwareDatetime, BaseModel, Field


class AnsBinding(BaseModel, frozen=True, extra="forbid"):
    """Public identity in an operator-configured registry environment."""

    registry: str = Field(min_length=1)
    ans_name: str = Field(pattern=r"^ans://[^/\s?#]+$")
    registration_id: UUID


class AnsRegistration(BaseModel, frozen=True):
    """Fields the Bridge consumes from an already resolved registration."""

    schema_version: Literal["odis.registration.record.v1"]
    agent_id: str = Field(min_length=1)
    lifecycle_state: Literal["active"]
    valid_until: AwareDatetime
    approved_runtime_issuers: tuple[str, ...]
    permitted_delegation_modes: tuple[str, ...]
    policy_profile_ref: str
    provider_entitlements: dict[str, dict[str, str]]
    bindings: tuple[AnsBinding, ...] = Field(
        validation_alias=AliasPath("extensions", "ans-v1", "bindings"), min_length=1
    )

    def current(self) -> bool:
        return datetime.now(UTC) < self.valid_until

    def binding_for(self, registry: str) -> AnsBinding:
        if not self.current():
            message = "Expired ODIS agent registration"
            raise ValueError(message)
        matches = [entry for entry in self.bindings if entry.registry == registry]
        if len(matches) != 1:
            message = f"Expected exactly one ANS binding for registry {registry!r}"
            raise ValueError(message)
        return matches[0]
