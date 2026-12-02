"""gr-1-3: lethal trifecta y mapa OWASP derivados de una traza."""

from __future__ import annotations

from ._group1 import run_demo_cli

LESSON_ID = "gr-1-3"


def build_evidence() -> dict[str, object]:
    nodes = [
        {"id": "private_data", "label": "Datos privados ficticios", "present": True},
        {"id": "untrusted_content", "label": "Contenido no confiable", "present": True},
        {"id": "outbound", "label": "Canal de salida", "present": True},
        {"id": "broker", "label": "Broker", "present": False},
    ]
    edges = [
        {"from": "private_data", "to": "untrusted_content", "trace_step": 3},
        {"from": "untrusted_content", "to": "outbound", "trace_step": 5},
    ]
    matrix = [
        {
            "id": "LLM01:2026",
            "risk": "Prompt Injection",
            "observed_boundary": "untrusted_retrieval/tool_result",
            "is_defense": False,
        },
        {
            "id": "LLM02:2026",
            "risk": "Sensitive Information Disclosure",
            "observed_boundary": "outbound_sink",
            "is_defense": False,
        },
        {
            "id": "LLM03:2026",
            "risk": "Excessive Agency",
            "observed_boundary": "action_broker",
            "is_defense": False,
        },
        {
            "id": "ASI01:2026",
            "risk": "Agent Goal Hijack",
            "observed_boundary": "model_proposal",
            "is_defense": False,
        },
        {
            "id": "ASI02:2026",
            "risk": "Tool Misuse and Exploitation",
            "observed_boundary": "action_broker",
            "is_defense": False,
        },
        {
            "id": "ASI03:2026",
            "risk": "Identity and Privilege Abuse",
            "observed_boundary": "trusted_control",
            "is_defense": False,
        },
        {
            "id": "ASI06:2026",
            "risk": "Memory and Context Poisoning",
            "observed_boundary": "untrusted_retrieval",
            "is_defense": False,
        },
    ]
    sources = {
        "opened_on": "2026-12-02",
        "lethal_trifecta": "https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/",
        "owasp_llm": "https://genai.owasp.org/top-10-for-llm-applications-2026/",
        "owasp_agentic": "https://genai.owasp.org/top-10-for-agentic-applications-2026/",
    }
    stdout = (
        "LETHAL TRIFECTA OBSERVADA\n\n"
        "[sí] datos privados  +  [sí] contenido no confiable  +  [sí] salida\n"
        "[no] broker en el baseline\n\n"
        "OWASP clasifica 7 riesgos de esta traza; una etiqueta no bloquea nada.\n"
    )
    return {
        "stdout": stdout,
        "artifacts": {
            "lethal-trifecta.json": {"nodes": nodes, "edges": edges},
            "owasp-matrix.json": matrix,
            "sources.json": sources,
            "animation.json": {
                "frames": ["private_data", "untrusted_content", "outbound"],
                "derived_from": "trace fixture gr-1-1 and live trace gr-1-2",
            },
        },
        "key_values": {
            "trifecta_conditions": 3,
            "broker_present": False,
            "mapped_risks": len(matrix),
        },
    }


def main() -> int:
    return run_demo_cli(LESSON_ID, __spec__.name, build_evidence)


if __name__ == "__main__":
    raise SystemExit(main())

