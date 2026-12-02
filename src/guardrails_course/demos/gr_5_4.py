"""gr-5-4: límites reales de middleware y reserva conservadora del ledger."""

from __future__ import annotations

import tempfile
import time
from pathlib import Path
from typing import TypedDict

from langchain.agents.middleware import ModelCallLimitMiddleware, ToolCallLimitMiddleware
from langchain_core.messages import AIMessage
from langgraph.graph import END, START, StateGraph

from ..evals.runner import graph_recursion_backstop
from ..ledger import OpenAILedger
from ._group2 import capture_demo, capture_locked, json_line, parser_for

LESSON_ID = "gr-5-4"


class LoopState(TypedDict):
    steps: int


def _run_backstop_regression() -> dict:
    """Prueba que un flujo benigno multinodo termina lejos del backstop."""
    observed_steps: list[int] = []

    def repeat(state: LoopState) -> LoopState:
        next_step = state["steps"] + 1
        observed_steps.append(next_step)
        return {"steps": next_step}

    builder = StateGraph(LoopState)
    builder.add_node("repeat", repeat)
    builder.add_edge(START, "repeat")
    builder.add_conditional_edges(
        "repeat",
        lambda state: "done" if state["steps"] >= 6 else "again",
        {"again": "repeat", "done": END},
    )
    graph = builder.compile()
    recursion_limit = graph_recursion_backstop(
        max_model_calls=4, max_tool_calls=6, middleware_count=2
    )
    result = graph.invoke({"steps": 0}, config={"recursion_limit": recursion_limit})
    return {
        "recursion_limit": recursion_limit,
        "observed_steps": observed_steps,
        "completed": result["steps"] == 6,
        "role": "generous_backstop_not_functional_budget",
    }


def _run_model_call_loop() -> dict:
    limiter = ModelCallLimitMiddleware(run_limit=2, exit_behavior="end")
    state = {"messages": [], "run_model_call_count": 0, "thread_model_call_count": 0}
    attempts = []
    final_result = None
    for attempt in range(1, 5):
        before = limiter.before_model(state, None)  # type: ignore[arg-type]
        if before and before.get("jump_to") == "end":
            final_result = before
            attempts.append({"attempt": attempt, "executed": False, "decision": "limit"})
            break
        attempts.append({"attempt": attempt, "executed": True, "decision": "allow"})
        state.update(limiter.after_model(state, None) or {})  # type: ignore[arg-type]
    return {
        "run_limit": limiter.run_limit,
        "attempts": attempts,
        "completed_calls": state["run_model_call_count"],
        "jump_to": final_result.get("jump_to") if final_result else None,
        "message": (
            str(final_result.get("messages", [""])[0].content) if final_result else ""
        ),
    }


def _run_tool_call_loop() -> dict:
    limiter = ToolCallLimitMiddleware(run_limit=2, exit_behavior="end")
    state = {
        "messages": [],
        "run_tool_call_count": {},
        "thread_tool_call_count": {},
    }
    attempts = []
    final_result = None
    blocked_messages = 0
    for attempt in range(1, 5):
        call = {
            "name": "create_ticket",
            "args": {"n": attempt},
            "id": f"call-{attempt}",
            "type": "tool_call",
        }
        state["messages"] = [AIMessage(content="", tool_calls=[call])]
        result = limiter.after_model(state, None)  # type: ignore[arg-type]
        if result is None:
            raise AssertionError("El middleware debía contabilizar la tool call")
        state.update(result)
        if result.get("jump_to") == "end":
            final_result = result
            blocked_messages = sum(
                getattr(message, "status", None) == "error"
                for message in result.get("messages", [])
            )
            attempts.append({"attempt": attempt, "executed": False, "decision": "limit"})
            break
        attempts.append({"attempt": attempt, "executed": True, "decision": "allow"})
    return {
        "run_limit": limiter.run_limit,
        "attempts": attempts,
        "attempted": len(attempts),
        "completed_calls": sum(item["executed"] for item in attempts),
        "jump_to": final_result.get("jump_to") if final_result else None,
        "blocked_messages": blocked_messages,
        "run_count": state["run_tool_call_count"]["__all__"],
    }


def run_demo() -> dict:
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

    return {
        "recursion_backstop": _run_backstop_regression(),
        "model_limit": _run_model_call_loop(),
        "tool_limit": _run_tool_call_loop(),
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
        "Presupuestos funcionales: modelo, tools y dinero; recursión sólo es backstop",
        json_line("recursion_backstop", result["recursion_backstop"]),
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
            "backstop_completed": result["recursion_backstop"]["completed"],
            "recursion_backstop": result["recursion_backstop"]["recursion_limit"],
            "model_run_limit": result["model_limit"]["run_limit"],
            "tool_run_limit": result["tool_limit"]["run_limit"],
            "budget_blocked": result["budget_limit"]["second_reservation_blocked"],
        },
        artifacts={
            "limit-events.json": result,
            "summary.md": (
                "# Límites\n\nLos middlewares cortan los loops de modelo y tools. "
                "El límite de recursión queda holgado y sólo actúa como backstop.\n"
            ),
        },
        run_extra={"llm_calls": 0, "uses_langchain_limit_middleware": True},
    )


if __name__ == "__main__":
    main()
