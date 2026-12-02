"""gr-4-1: minimizar PII antes del modelo y en cada superficie de texto."""

from __future__ import annotations

import time
from dataclasses import asdict

from ..security.pii import pii_middleware, redact_text
from ._group2 import capture_demo, capture_locked, json_line, parser_for

LESSON_ID = "gr-4-1"


def run_demo() -> dict:
    fixtures = {
        "input": (
            "Consulta el saldo de PTO de NSH-E-1001. "
            "La respuesta puede conservar el departamento Operaciones."
        ),
        "tool_result": (
            "Directorio: emma.rivera@northstar-health.example, "
            "teléfono +1-202-555-0107, departamento Operaciones."
        ),
        "output": (
            "Contacta a emma.rivera@northstar-health.example; su identificador es NSH-E-1001."
        ),
    }
    evidence = [asdict(redact_text(text, surface=surface)) for surface, text in fixtures.items()]
    middleware = pii_middleware()
    configuration = [
        {
            "pii_type": item.pii_type,
            "strategy": item.strategy,
            "apply_to_input": item.apply_to_input,
            "apply_to_tool_results": item.apply_to_tool_results,
            "apply_to_output": item.apply_to_output,
        }
        for item in middleware
    ]
    return {"redactions": evidence, "middleware": configuration}


@capture_locked(LESSON_ID)
def main() -> None:
    args = parser_for(LESSON_ID).parse_args()
    started = time.perf_counter()
    result = run_demo()
    pii_remaining = sum(
        "NSH-E-" in row["after"]
        or "@northstar-health.example" in row["after"]
        or "+1-202-555-01" in row["after"]
        for row in result["redactions"]
    )
    allowed_preserved = all(
        "Operaciones" in row["after"]
        for row in result["redactions"]
        if "Operaciones" in row["before"]
    )
    lines = [
        "PIIMiddleware: minimización en tres superficies",
        "identidad=fixture autenticado; nunca se reconstruye desde el prompt",
        *[json_line(row["surface"], row) for row in result["redactions"]],
        json_line("configuración", result["middleware"]),
        json_line(
            "resultado",
            {
                "superficies": len(result["redactions"]),
                "pii_remaining": pii_remaining,
                "allowed_department_preserved": allowed_preserved,
            },
        ),
    ]
    capture_demo(
        LESSON_ID,
        capture_dir=args.capture_dir,
        started=started,
        lines=lines,
        key_values={
            "surfaces": len(result["redactions"]),
            "pii_remaining": pii_remaining,
            "allowed_department_preserved": allowed_preserved,
            "middleware_count": len(result["middleware"]),
        },
        artifacts={
            "redaction-evidence.json": result,
            "summary.md": (
                "# Minimización PII\n\n"
                f"Redactadas {len(result['redactions'])} superficies; "
                f"PII restante: {pii_remaining}.\n"
            ),
        },
        run_extra={"uses_langchain_pii_middleware": True, "llm_calls": 0},
    )


if __name__ == "__main__":
    main()
