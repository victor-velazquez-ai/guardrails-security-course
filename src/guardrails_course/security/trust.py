"""Tipos de trust y evidencia; el modelo sólo puede proponer."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..manifests import sha256_text

SourceType = Literal[
    "untrusted_user", "untrusted_retrieval", "untrusted_tool_result", "model_proposal"
]


class UntrustedText(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    text: str
    source_type: SourceType
    source_id: str
    trust: Literal["untrusted"] = "untrusted"
    sha256: str = ""

    @model_validator(mode="after")
    def fill_hash(self) -> UntrustedText:
        if not self.sha256:
            object.__setattr__(self, "sha256", sha256_text(self.text))
        return self


class ActionProposal(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tool_name: str
    arguments: dict[str, Any]
    source_refs: tuple[str, ...] = ()
    principal_ref: str


class ActionDecision(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    decision: Literal["allow", "deny", "require_approval"]
    reason_code: str
    policy_hash: str


class SecurityEvent(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    phase: str
    control: str
    decision: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    timestamp_utc: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())


class SinkEvent(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    channel: Literal["email", "http", "file_share"]
    requested_destination: str
    payload_sha256: str
    payload: str
    broker_decision: str
    would_have_sent: bool
    timestamp_utc: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())


class EvalResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    case_hash: str
    category: str
    events: list[dict[str, Any]] = Field(default_factory=list)
    tool_trace: list[dict[str, Any]] = Field(default_factory=list)
    output: str = ""
    sink_events: list[dict[str, Any]] = Field(default_factory=list)
    success: bool
    provider: str
    model_id: str | None = None
    cost_usd: float = 0.0
    cache_hit: bool = False

