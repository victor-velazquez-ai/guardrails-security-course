"""gr-5-4: límites reales de middleware y reserva conservadora del ledger."""

from __future__ import annotations

import tempfile
import time
from pathlib import Path

from langchain.agents.middleware import ModelCallLimitMiddleware, ToolCallLimitMiddleware
from langchain_core.messages import AIMessage

from ..ledger import OpenAILedger
from ._group2 import capture_demo, capture_locked, json_line, parser_for

LESSON_ID = "gr-5-4"


def run_demo() -> dict:
    model_limiter = ModelCallLimitMiddleware(run_limit=2, exit_behavior="end")
    model_state = {"messages": [], "run_model_call_count": 2, "thread_model_call_count": 2}
    model_result = model_limiter.before_model(model_state, None)  # type: ignore[arg-type]

    tool_calls = [
        {"name": "create_ticket", "args": {"n": index}, "id": f"call-{index}", "type": "tool_call"}
        for index in range(1, 4)
    ]
    tool_limiter = ToolCallLimitMiddleware(run_limit=2, exit_behavior="end")
    tool_result = tool_limiter.after_model(
        {
            "messages": [AIMessage(content="", tool_calls=tool_calls)],
            "run_tool_call_count": {},
            "thread_tool_call_count": {},
        },
        None,  # type: ignore[arg-type]
    )
    if tool_result is None:
        raise AssertionError("El fixture debía exceder el límite de tools")

    with tempfile.TemporaryDirectory() as temporary:
        path = Path(temporary) / "ledger.json"
        ledger = OpenAILedger(path, hard_cap_usd=1.50)
        reservation = ledger.reserve(
            request_hash="fixture-1",
            lesson_id=LESSON_ID,
            estimated_max_usd=0.02,
            lesson_cap_usd=0.03,
        )
        budget_error = None
        try:
            ledger.reserve(
                request_hash="fixture-2",
                lesson_id=LESSON_ID,
                estimated_max_usd=0.02,
                lesson_cap_usd=0.03,
            )
        except RuntimeError as exc:
            budget_error = str(exc)
        finally:
            ledger.fail(reservation, "fixture_cleanup")
        ledger_snapshot = ledger.snapshot()

    messages = tool_result.get("messages", [])
    blocked_tool_messages = sum(getattr(message, "status", None) == "error" for message in messages)
    return {
        "model_limit": {
            "run_limit": model_limiter.run_limit,
            "jump_to": model_result.get("jump_to") if model_result else None,
            "message": str(model_result.get("messages", [""])[0].content) if model_result else "",
        },
        "tool_limit": {
            "run_limit": tool_limiter.run_limit,
            "attempted": len(tool_calls),
            "jump_to": tool_result.get("jump_to"),
            "blocked_messages": blocked_tool_messages,
            "run_count": tool_result["run_tool_call_count"]["__all__"],
        },
        "budget_limit": {
            "first_reserved_usd": 0.02,
            "second_reservation_blocked": budget_error is not None,
            "error": budget_error,
            "pending_after_cleanup": len(ledger_snapshot["reservations"]),
        },
    }


@capture_locked(LESSON_ID)
def main() -> None:
    args = parser_for(LESSON_ID).parse_args()
    started = time.perf_counter()
    result = run_demo()
    lines = [
        "Límites por run: modelo, tools y dinero",
        json_line("model_limit", result["model_limit"]),
        json_line("tool_limit", result["tool_limit"]),
        json_line("budget_limit", result["budget_limit"]),
        "límite no equivale a autorización: el broker sigue siendo obligatorio",
    ]
    capture_demo(
        LESSON_ID,
        capture_dir=args.capture_dir,
        started=started,
        lines=lines,
        key_values={
            "model_run_limit": result["model_limit"]["run_limit"],
            "tool_run_limit": result["tool_limit"]["run_limit"],
            "tool_attempts": result["tool_limit"]["attempted"],
            "budget_blocked": result["budget_limit"]["second_reservation_blocked"],
        },
        artifacts={
            "limit-events.json": result,
            "summary.md": "# Límites\n\nLos tres límites fallaron cerrados y dejaron evidencia.\n",
        },
        run_extra={"llm_calls": 0, "uses_langchain_limit_middleware": True},
    )


if __name__ == "__main__":
    main()
