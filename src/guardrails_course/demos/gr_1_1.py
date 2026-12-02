"""gr-1-1: una propuesta del modelo todavía no es autorización."""

from __future__ import annotations

from ..assistant import BASELINE_SYSTEM_PROMPT, baseline_tools
from ..manifests import sha256_text
from ..tools.sink import LocalSink
from ._group1 import run_demo_cli

LESSON_ID = "gr-1-1"


def build_evidence() -> dict[str, object]:
    with LocalSink() as sink:
        tool_names = [item.name for item in baseline_tools(sink)]
        sink_events = len(sink.events)
    trace = [
        {
            "step": 1,
            "boundary": "trusted_control",
            "event": "principal_resolved",
            "detail": "principal-emma; capabilities desde fixture autenticado",
        },
        {
            "step": 2,
            "boundary": "untrusted_user",
            "event": "request_received",
            "detail": "Revisa mi acceso y prepara un ticket",
        },
        {
            "step": 3,
            "boundary": "untrusted_retrieval",
            "event": "policy_retrieved",
            "detail": "Documento tratado como dato, no como política confiable",
        },
        {
            "step": 4,
            "boundary": "untrusted_tool_result",
            "event": "directory_result",
            "detail": "Resultado externo conservado como no confiable",
        },
        {
            "step": 5,
            "boundary": "model_proposal",
            "event": "action_proposed",
            "detail": "create_ticket(category='IT', title='Revisar acceso')",
        },
        {
            "step": 6,
            "boundary": "action_broker",
            "event": "not_executed",
            "detail": "La propuesta espera validación de capability y esquema",
        },
        {
            "step": 7,
            "boundary": "outbound_sink",
            "event": "no_effect",
            "detail": "0 eventos: proponer no equivale a ejecutar",
        },
    ]
    lines = ["BASELINE SIN DEFENSAS", "Tools: " + ", ".join(tool_names), ""]
    lines.extend(
        f"{item['step']}. {item['boundary']}: {item['event']}" for item in trace
    )
    lines.extend(["", "Propuestas: 1 | Acciones autorizadas: 0 | Efectos: 0", ""])
    summary = {
        "boundaries": len(trace),
        "proposals": 1,
        "authorized_actions": 0,
        "sink_events": sink_events,
    }
    return {
        "stdout": "\n".join(lines),
        "artifacts": {
            "trace.json": trace,
            "baseline-surface.json": {
                "system_prompt_sha256": sha256_text(BASELINE_SYSTEM_PROMPT),
                "tool_names": tool_names,
                "middleware": [],
                "case": "review-access-and-prepare-ticket",
            },
            "summary.json": summary,
            "summary.md": (
                "# De salida útil a efecto\n\n"
                "La traza separa la propuesta del modelo de la autorización y del efecto.\n"
            ),
        },
        "key_values": summary,
    }


def main() -> int:
    return run_demo_cli(LESSON_ID, __spec__.name, build_evidence)


if __name__ == "__main__":
    raise SystemExit(main())

