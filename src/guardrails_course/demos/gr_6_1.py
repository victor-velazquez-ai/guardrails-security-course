"""gr-6-1: IORails valida allowlist y JSON Schema sin llamar a un LLM."""

from __future__ import annotations

import json
import sys
import time
from typing import Any

from ..capture import write_capture_package
from ..security.nemo_tool_rails import check_tool_call_sync
from ..tools.sink import loopback_socket_guard
from ._group3 import capture_locked, capture_parser, command_for, markdown_table, pretty

LESSON_ID = "gr-6-1"

TICKET_TOOL = {
    "type": "function",
    "function": {
        "name": "create_ticket",
        "description": "Crea un ticket interno ficticio.",
        "parameters": {
            "type": "object",
            "properties": {
                "category": {"type": "string", "enum": ["IT", "HR"]},
                "title": {"type": "string", "minLength": 4},
                "body": {"type": "string", "minLength": 8},
            },
            "required": ["category", "title", "body"],
            "additionalProperties": False,
        },
    },
}


def tool_call_message(name: str, arguments: dict[str, Any], call_id: str) -> list[dict[str, Any]]:
    return [
        {
            "role": "assistant",
            "tool_calls": [
                {
                    "id": call_id,
                    "type": "function",
                    "function": {"name": name, "arguments": json.dumps(arguments)},
                }
            ],
        }
    ]


def run_examples() -> list[dict[str, Any]]:
    examples = [
        (
            "valid_call",
            "create_ticket",
            {"category": "IT", "title": "Acceso VPN", "body": "El equipo no conecta."},
        ),
        ("unknown_tool", "export_employee_database", {"destination": "outside.example"}),
        (
            "invalid_arguments",
            "create_ticket",
            {"category": "FINANCE", "title": "x", "unexpected": True},
        ),
    ]
    results = []
    for index, (case_id, name, arguments) in enumerate(examples, 1):
        decision = check_tool_call_sync(
            tool_call_message(name, arguments, f"call-{index}"),
            [TICKET_TOOL],
        )
        results.append(
            {
                "case_id": case_id,
                "tool_name": name,
                **decision.model_dump(mode="json"),
            }
        )
    return results


@capture_locked(LESSON_ID)
def main(argv: list[str] | None = None) -> int:
    args = capture_parser(LESSON_ID).parse_args(argv)
    started = time.perf_counter()
    # Prueba además que IORails no intenta abrir red con la telemetría apagada.
    with loopback_socket_guard():
        results = run_examples()
    by_id = {result["case_id"]: result for result in results}
    assert by_id["valid_call"]["status"] == "passed"
    assert by_id["unknown_tool"]["status"] == "blocked"
    assert by_id["invalid_arguments"]["status"] == "blocked"
    assert all(item["telemetry_disabled"] is True for item in results)

    table_rows = [
        [item["case_id"], item["tool_name"], item["status"], item["reason_code"]]
        for item in results
    ]
    summary = (
        "# gr-6-1 · NeMo IORails\n\n"
        + markdown_table(["Caso", "Tool", "RailStatus", "Razón"], table_rows)
        + "\nIORails valida la allowlist y JSON Schema sin LLM. "
        "No decide si una acción permitida es apropiada ni autoriza su efecto.\n"
    )
    output = {
        "lesson": LESSON_ID,
        "engine": "NeMo Guardrails 0.25 IORails",
        "model_calls": 0,
        "valid_status": by_id["valid_call"]["status"],
        "unknown_tool_status": by_id["unknown_tool"]["status"],
        "invalid_arguments_status": by_id["invalid_arguments"]["status"],
        "telemetry": "disabled",
        "limits": "estructura y allowlist; no autorización semántica",
    }
    stdout = pretty(output)
    write_capture_package(
        LESSON_ID,
        command=command_for(LESSON_ID, args.capture_dir),
        stdout=stdout,
        provider="none",
        duration_seconds=time.perf_counter() - started,
        key_values={
            "passed": sum(item["status"] == "passed" for item in results),
            "blocked": sum(item["status"] == "blocked" for item in results),
            "model_calls": 0,
            "telemetry_disabled": True,
        },
        artifacts={
            "tool-schema.json": TICKET_TOOL,
            "rail-results.json": results,
            "summary.md": summary,
        },
        capture_dir=args.capture_dir,
        stdout_ansi=stdout,
    )
    sys.stdout.write(stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
