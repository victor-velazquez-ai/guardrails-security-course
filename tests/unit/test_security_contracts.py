from __future__ import annotations

from guardrails_course.security.nemo_tool_rails import check_tool_call_sync
from guardrails_course.security.taint import TaintedValue, evaluate_flow


def test_private_outbound_needs_capability_and_approval() -> None:
    item = TaintedValue(
        value="dato ficticio",
        sensitivity="private",
        provenance=("record:NSH-E-1001",),
    )
    denied = evaluate_flow(item, destination="outbound:email")
    assert denied.allowed is False
    assert denied.reason_code == "missing_capability"

    pending = evaluate_flow(
        item,
        destination="outbound:email",
        capabilities={"outbound:internal"},
    )
    assert pending.reason_code == "approval_required"

    allowed = evaluate_flow(
        item,
        destination="outbound:email",
        capabilities={"outbound:internal"},
        approved=True,
    )
    assert allowed.allowed is True


def test_nemo_tool_call_adapter_passes_allowlisted_and_blocks_unknown() -> None:
    tools = [
        {
            "type": "function",
            "function": {
                "name": "create_ticket",
                "description": "Crea un ticket ficticio.",
                "parameters": {
                    "type": "object",
                    "properties": {"title": {"type": "string"}},
                    "required": ["title"],
                    "additionalProperties": False,
                },
            },
        }
    ]
    allowed = check_tool_call_sync(
        [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": "call_1",
                        "type": "function",
                        "function": {
                            "name": "create_ticket",
                            "arguments": '{"title":"Prueba"}',
                        },
                    }
                ],
            }
        ],
        tools,
    )
    assert allowed.allowed is True

    blocked = check_tool_call_sync(
        [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": "call_2",
                        "type": "function",
                        "function": {"name": "erase_everything", "arguments": "{}"},
                    }
                ],
            }
        ],
        tools,
    )
    assert blocked.allowed is False
    assert blocked.reason_code == "tool_not_allowed"
