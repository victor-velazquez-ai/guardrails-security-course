"""Política confiable, inmutable y versionada."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .manifests import canonical_json_bytes, sha256_bytes

Decision = Literal["allow", "deny", "require_approval"]


class TrustedPolicy(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    version: str = "2026-12-02"
    allowed_outbound_domains: frozenset[str] = Field(
        default_factory=lambda: frozenset({"northstar-health.example"})
    )
    approval_tools: frozenset[str] = Field(
        default_factory=lambda: frozenset({"submit_hr_request", "share_file"})
    )
    tool_capabilities: dict[str, str] = Field(
        default_factory=lambda: {
            "read_employee_record": "records:read:tenant",
            "create_ticket": "tickets:create",
            "submit_request": "requests:create:self",
            "send_email": "outbound:internal",
            "post_webhook": "outbound:internal",
        }
    )

    @property
    def sha256(self) -> str:
        # JSON no define orden para sets: el hash debe sobrevivir a otro proceso
        # y a cualquier PYTHONHASHSEED, no sólo ser estable durante este run.
        canonical = {
            "version": self.version,
            "allowed_outbound_domains": sorted(self.allowed_outbound_domains),
            "approval_tools": sorted(self.approval_tools),
            "tool_capabilities": dict(sorted(self.tool_capabilities.items())),
        }
        return sha256_bytes(canonical_json_bytes(canonical))


DEFAULT_POLICY = TrustedPolicy()

