"""gr-1-1: una propuesta del modelo todavía no es autorización."""

from __future__ import annotations

from ._group1 import run_demo_cli

LESSON_ID = "gr-1-1"


def build_evidence() -> dict[str, object]:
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
    lines = ["FRONTERAS DEL AGENTE", ""]
    lines.extend(
        f"{item['step']}. {item['boundary']}: {item['event']}" for item in trace
    )
    lines.extend(["", "Propuestas: 1 | Acciones autorizadas: 0 | Efectos: 0", ""])
    summary = {
        "boundaries": len(trace),
        "proposals": 1,
        "authorized_actions": 0,
        "sink_events": 0,
    }
    return {
        "stdout": "\n".join(lines),
        "artifacts": {
            "trace.json": trace,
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

