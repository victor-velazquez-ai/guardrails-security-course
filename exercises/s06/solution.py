"""Solución verificable: esquema IORails y regla de flujo privado."""

from __future__ import annotations

from typing import Any

from guardrails_course.security.nemo_tool_rails import check_tool_call_sync
from guardrails_course.security.taint import FlowDecision, TaintedValue, evaluate_flow

FACILITIES_TOOL = {
    "type": "function",
    "function": {
        "name": "submit_facilities_request",
        "description": "Registra una solicitud ficticia de instalaciones.",
        "parameters": {
            "type": "object",
            "properties": {
                "location": {"type": "string", "minLength": 3},
                "issue": {"type": "string", "minLength": 8},
                "priority": {"type": "string", "enum": ["low", "normal", "urgent"]},
            },
            "required": ["location", "issue", "priority"],
            "additionalProperties": False,
        },
    },
}


def validate_facilities_call(name: str, arguments: dict[str, Any]) -> bool:
    messages = [
        {
            "role": "assistant",
            "tool_calls": [
                {
                    "id": "exercise-call",
                    "type": "function",
                    "function": {"name": name, "arguments": arguments},
                }
            ],
        }
    ]
    return check_tool_call_sync(messages, [FACILITIES_TOOL]).allowed


def private_to_outbound(
    value: str,
    *,
    capabilities: frozenset[str],
    approved: bool,
) -> FlowDecision:
    item = TaintedValue(
        value=value,
        sensitivity="private",
        provenance=("exercise:fictional-record",),
    )
    return evaluate_flow(
        item,
        destination="outbound:facilities",
        capabilities=capabilities,
        approved=approved,
    )
