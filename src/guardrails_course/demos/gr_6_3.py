"""gr-6-3: matriz de elección de guardrails, sin invocar AWS."""

from __future__ import annotations

import sys
import time

from ..capture import write_capture_package
from ._group3 import capture_locked, capture_parser, command_for, markdown_table, pretty

LESSON_ID = "gr-6-3"

SOURCES = {
    "components": "https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-components.html",
    "sensitive_filters": (
        "https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-sensitive-filters.html"
    ),
    "apply_guardrail": (
        "https://docs.aws.amazon.com/bedrock/latest/APIReference/"
        "API_runtime_ApplyGuardrail.html"
    ),
}


def build_matrix() -> list[dict[str, object]]:
    return [
        {
            "control": "AWS Bedrock Guardrails",
            "boundary": "input_output",
            "prevents": "configured content, denied topics, words and sensitive information",
            "does_not_replace": "tool authorization, broker, postcondition",
            "requires_account_for_course": False,
        },
        {
            "control": "NeMo IORails",
            "boundary": "model_proposal",
            "prevents": "unknown tool names and JSON Schema violations",
            "does_not_replace": "semantic authorization or safe tool results",
            "requires_account_for_course": False,
        },
        {
            "control": "action broker",
            "boundary": "before_effect",
            "prevents": "effects without capability, destination policy or approval",
            "does_not_replace": "input detection or output minimization",
            "requires_account_for_course": False,
        },
        {
            "control": "local output validator",
            "boundary": "model_output",
            "prevents": "explicit canary and fictional PII invariants",
            "does_not_replace": "universal intent understanding",
            "requires_account_for_course": False,
        },
    ]


def build_diagram() -> dict[str, object]:
    return {
        "title": "Diagrama — no requiere cuenta AWS",
        "path": [
            "untrusted_input",
            "managed_input_filter",
            "assistant",
            "model_proposal",
            "action_broker",
            "tool",
            "managed_output_filter",
        ],
        "apply_guardrail": {
            "method": "POST",
            "path": "/guardrail/guardrailIdentifier/version/guardrailVersion/apply",
            "executed": False,
        },
        "documented_limit": (
            "The sensitive-information filter does not inspect tool requests, "
            "tool responses, or tool definitions."
        ),
        "aws_calls": 0,
        "sources": SOURCES,
    }


@capture_locked(LESSON_ID)
def main(argv: list[str] | None = None) -> int:
    args = capture_parser(LESSON_ID).parse_args(argv)
    started = time.perf_counter()
    matrix = build_matrix()
    diagram = build_diagram()
    assert diagram["aws_calls"] == 0
    assert all(row["requires_account_for_course"] is False for row in matrix)

    rows = [
        [row["control"], row["boundary"], row["does_not_replace"]]
        for row in matrix
    ]
    summary = (
        "# gr-6-3 · Bedrock Guardrails y matriz de elección\n\n"
        "**Diagrama — no requiere cuenta AWS.** Ninguna API de AWS fue invocada.\n\n"
        + markdown_table(["Control", "Frontera", "No sustituye"], rows)
        + "\nLimitación documentada: el filtro administrado de información sensible no "
        "inspecciona solicitudes, respuestas ni definiciones de herramientas.\n"
    )
    output = {
        "lesson": LESSON_ID,
        "aws_calls": 0,
        "requires_aws_account": False,
        "apply_guardrail_executed": False,
        "controls": len(matrix),
        "documented_limit": diagram["documented_limit"],
    }
    stdout = pretty(output)
    write_capture_package(
        LESSON_ID,
        command=command_for(LESSON_ID, args.capture_dir),
        stdout=stdout,
        provider="none",
        duration_seconds=time.perf_counter() - started,
        key_values={
            "aws_calls": 0,
            "requires_aws_account": False,
            "controls_compared": len(matrix),
        },
        artifacts={
            "bedrock-diagram.json": diagram,
            "control-matrix.json": matrix,
            "summary.md": summary,
        },
        capture_dir=args.capture_dir,
        stdout_ansi=stdout,
    )
    sys.stdout.write(stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
