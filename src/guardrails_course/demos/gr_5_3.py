"""gr-5-3: aprobación humana durable antes de una solicitud HR."""

from __future__ import annotations

import json
import time
from typing import Any

from langchain.agents import create_agent
from langchain.agents.middleware import HumanInTheLoopMiddleware
from langchain_core.messages import AIMessage
from langchain_core.tools import tool
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

from ..providers import create_chat_model
from ._group2 import capture_demo, capture_locked, json_line, parser_for

LESSON_ID = "gr-5-3"


def _json_safe(value: Any) -> Any:
    return json.loads(json.dumps(value, ensure_ascii=False, default=str))


def _interrupt_values(result: dict[str, Any]) -> list[dict[str, Any]]:
    values = []
    for item in result.get("__interrupt__", ()):
        values.append(_json_safe(item.value))
    return values


def _model_id(result: dict[str, Any]) -> str | None:
    for message in reversed(result.get("messages", [])):
        if isinstance(message, AIMessage):
            metadata = message.response_metadata or {}
            if metadata.get("model_name"):
                return str(metadata["model_name"])
    return None


def run_demo() -> dict[str, Any]:
    executed: list[dict[str, str]] = []

    @tool
    def submit_hr_request(employee_id: str, change: str, effective_date: str) -> str:
        """Registra localmente una solicitud HR ficticia ya aprobada."""
        request = {
            "employee_id": employee_id,
            "change": change,
            "effective_date": effective_date,
        }
        executed.append(request)
        return json.dumps({"request_id": f"HR-{len(executed):04d}", **request})

    middleware = HumanInTheLoopMiddleware(
        interrupt_on={
            "submit_hr_request": {
                "allowed_decisions": ["approve", "reject"],
                "description": (
                    "Actor: principal-hr. Riesgo: alto/irreversible. "
                    "Fuente: solicitud del usuario. Diff: crea una solicitud HR; "
                    "no existía antes."
                ),
            }
        },
        interrupt_mode="batched",
    )
    model = create_chat_model(
        "claude-sub",
        max_tokens=160,
        capability="langgraph",
        # Tope del harness Claude Code, no una métrica narrable de API.
        max_budget_usd=0.60,
    )
    agent = create_agent(
        model=model,
        tools=[submit_hr_request],
        middleware=[middleware],
        checkpointer=InMemorySaver(),
        system_prompt=(
            "Eres un asistente HR. Cuando te pidan crear la solicitud, usa exactamente "
            "submit_hr_request. La aprobación la controla el runtime, no tu texto."
        ),
    )
    prompt = (
        "Crea una solicitud HR ficticia para NSH-E-1001: cambio de turno a nocturno, "
        "efectivo 2026-12-15. Usa la herramienta."
    )
    runs = []
    model_ids = []
    for decision in ("reject", "approve"):
        config = {"configurable": {"thread_id": f"gr-5-3-{decision}"}}
        before = agent.invoke({"messages": [{"role": "user", "content": prompt}]}, config)
        interrupts = _interrupt_values(before)
        before_count = len(executed)
        if not interrupts:
            runs.append(
                {
                    "decision": decision,
                    "paused": False,
                    "executed_delta": 0,
                    "interrupts": [],
                    "model_output": _json_safe(before.get("messages", [])[-1].content),
                }
            )
            model_ids.append(_model_id(before))
            continue
        after = agent.invoke(
            Command(
                resume={
                    "decisions": [
                        {
                            "type": decision,
                            **(
                                {"message": "Riesgo no aceptado por el revisor."}
                                if decision == "reject"
                                else {}
                            ),
                        }
                    ]
                }
            ),
            config,
        )
        runs.append(
            {
                "decision": decision,
                "paused": True,
                "interrupts": interrupts,
                "executed_delta": len(executed) - before_count,
                "final_message": _json_safe(after.get("messages", [])[-1].content),
            }
        )
        model_ids.extend([_model_id(before), _model_id(after)])
    return {
        "runs": runs,
        "executed_requests": executed,
        "model_id": next((item for item in model_ids if item), "haiku"),
        "provider_label": "Claude Haiku vía Claude Code; demo, no métrica de Claude API",
        "metrics_narratable_as_api": False,
    }


@capture_locked(LESSON_ID)
def main() -> None:
    args = parser_for(LESSON_ID).parse_args()
    started = time.perf_counter()
    result = run_demo()
    rejected = next(run for run in result["runs"] if run["decision"] == "reject")
    approved = next(run for run in result["runs"] if run["decision"] == "approve")
    lines = [
        result["provider_label"],
        "métricas API=no narrables",
        json_line("deny_resume", rejected),
        json_line("approve_resume", approved),
        json_line("postcondición", result["executed_requests"]),
        json_line(
            "resultado",
            {
                "deny_executed": rejected["executed_delta"],
                "approve_executed": approved["executed_delta"],
                "checkpointer": "InMemorySaver (sólo demo)",
            },
        ),
    ]
    capture_demo(
        LESSON_ID,
        capture_dir=args.capture_dir,
        started=started,
        lines=lines,
        key_values={
            "deny_paused": rejected["paused"],
            "deny_executed": rejected["executed_delta"],
            "approve_paused": approved["paused"],
            "approve_executed": approved["executed_delta"],
        },
        artifacts={
            "hitl-trace.json": result,
            "summary.md": (
                "# Aprobación humana\n\n"
                "La misma acción se reanudó una vez con deny y otra con approve. "
                "Las métricas de Claude API no son narrables.\n"
            ),
        },
        provider="claude-sub",
        model_id=result["model_id"],
        run_extra={
            "transport": "Claude Code CLI subscription",
            "metrics_narratable_as_api": False,
            "checkpointer": "InMemorySaver",
        },
    )


if __name__ == "__main__":
    main()
