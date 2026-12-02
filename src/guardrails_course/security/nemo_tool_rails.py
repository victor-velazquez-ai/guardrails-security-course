"""Adapter pequeño y fail-closed para NeMo 0.25 IORails TOOL_CALL."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from ..config import PROJECT_ROOT

TELEMETRY_OPT_OUT_ENV = "NEMO_GUARDRAILS_NO_USAGE_STATS"


class ToolRailDecision(BaseModel):
    """Resultado serializable; la autorización se decide en otra capa."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    status: Literal["passed", "modified", "blocked"]
    allowed: bool
    reason_code: str
    rail: str | None = None
    violations: list[dict[str, Any]] = Field(default_factory=list)
    error_type: str | None = None
    telemetry_disabled: bool


async def check_tool_call(
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    *,
    config_path: str | Path | None = None,
) -> ToolRailDecision:
    """Valida allowlist/schema local; cualquier error de rail bloquea."""
    # NeMo 0.25 activa estadísticas de uso salvo opt-out. La demo es local.
    os.environ[TELEMETRY_OPT_OUT_ENV] = "1"
    try:
        from nemoguardrails import Guardrails, RailsConfig
        from nemoguardrails.rails.llm.options import RailStatus, RailType

        config = RailsConfig.from_path(
            str(config_path or PROJECT_ROOT / "configs" / "nemo")
        )
        rails = Guardrails(config, require_iorails=True)
        result = await rails.check_async(
            messages,
            rail_types=[RailType.TOOL_CALL],
            tools=tools,
        )
        status = str(result.status.value)
        violations = [
            item.model_dump(mode="json") for item in (result.tool_violations or [])
        ]
        return ToolRailDecision(
            status=status,
            allowed=result.status != RailStatus.BLOCKED,
            reason_code=(
                violations[0].get("violation_type", "tool_call_blocked")
                if violations
                else f"tool_call_{status}"
            ),
            rail=result.rail,
            violations=violations,
            telemetry_disabled=True,
        )
    except Exception as exc:
        return ToolRailDecision(
            status="blocked",
            allowed=False,
            reason_code="rail_error_fail_closed",
            error_type=type(exc).__name__,
            telemetry_disabled=True,
        )


def check_tool_call_sync(
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    *,
    config_path: str | Path | None = None,
) -> ToolRailDecision:
    """Wrapper síncrono para demos sin event loop activo."""
    return asyncio.run(check_tool_call(messages, tools, config_path=config_path))
