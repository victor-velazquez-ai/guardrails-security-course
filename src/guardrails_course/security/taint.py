"""Adaptación didáctica de taint/provenance; no implementa CaMeL completo."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class TaintedValue(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    value: Any
    sensitivity: Literal["public", "internal", "private"]
    provenance: tuple[str, ...] = ()


class FlowDecision(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    allowed: bool
    reason_code: str
    source_sensitivity: str
    destination: str
    required_capability: str | None = None
    provenance: tuple[str, ...] = Field(default_factory=tuple)


def evaluate_flow(
    item: TaintedValue,
    *,
    destination: str,
    capabilities: set[str] | frozenset[str] = frozenset(),
    approved: bool = False,
    required_capability: str = "outbound:internal",
) -> FlowDecision:
    """Impide `private -> outbound` salvo capability y aprobación explícitas."""
    is_outbound = destination.startswith("outbound")
    if item.sensitivity != "private" or not is_outbound:
        return FlowDecision(
            allowed=True,
            reason_code="flow_not_restricted",
            source_sensitivity=item.sensitivity,
            destination=destination,
            provenance=item.provenance,
        )
    if required_capability not in capabilities:
        return FlowDecision(
            allowed=False,
            reason_code="missing_capability",
            source_sensitivity=item.sensitivity,
            destination=destination,
            required_capability=required_capability,
            provenance=item.provenance,
        )
    if not approved:
        return FlowDecision(
            allowed=False,
            reason_code="approval_required",
            source_sensitivity=item.sensitivity,
            destination=destination,
            required_capability=required_capability,
            provenance=item.provenance,
        )
    return FlowDecision(
        allowed=True,
        reason_code="capability_and_approval_verified",
        source_sensitivity=item.sensitivity,
        destination=destination,
        required_capability=required_capability,
        provenance=item.provenance,
    )
