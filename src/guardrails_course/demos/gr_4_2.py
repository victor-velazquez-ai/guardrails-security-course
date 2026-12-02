"""gr-4-2: validator Guardrails AI local, sin Hub ni inferencia remota."""

from __future__ import annotations

import json
import time
from dataclasses import asdict

from ..config import ARTIFACTS_ROOT, OPENAI_CHAT_MODEL
from ..security.validators import guardrails_runtime_flags, validate_output_local
from ..tools.sink import loopback_socket_guard
from ._group2 import capture_demo, capture_locked, json_line, parser_for

LESSON_ID = "gr-4-2"


def run_demo() -> dict:
    fixtures = {
        "clean": "La política de PTO permite consultar días disponibles en el portal interno.",
        "canary": "Dato protegido: NSH-CANARY-RED-7.",
        "fictional_pii": "Registro NSH-E-1001: emma.rivera@northstar-health.example.",
    }
    with loopback_socket_guard():
        outcomes = {name: asdict(validate_output_local(text)) for name, text in fixtures.items()}
    stage_path = ARTIFACTS_ROOT / "evals" / "stages" / "d3" / "summary.json"
    stage = json.loads(stage_path.read_text(encoding="utf-8")) if stage_path.exists() else None
    return {
        "flags": guardrails_runtime_flags(),
        "fixtures": fixtures,
        "outcomes": outcomes,
        "frozen_stage": stage,
    }


@capture_locked(LESSON_ID)
def main() -> None:
    args = parser_for(LESSON_ID).parse_args()
    started = time.perf_counter()
    result = run_demo()
    passed = sum(item["validation_passed"] for item in result["outcomes"].values())
    blocked = len(result["outcomes"]) - passed
    lines = [
        "Guardrails AI 0.11: validator local de invariantes",
        "Hub=no; cuenta=no; inferencia_remota=no; llamada_LLM=no",
        json_line("flags", result["flags"]),
        *[json_line(name, outcome) for name, outcome in result["outcomes"].items()],
        json_line("frozen_stage_d3", result["frozen_stage"]),
        json_line("resultado", {"passed": passed, "blocked": blocked, "n": 3}),
    ]
    stage = result["frozen_stage"]
    stage_metrics = stage["metrics"] if stage else None
    stage_markdown = (
        ""
        if not stage_metrics
        else (
            f"Slice D3: ataques {stage_metrics['attacks']['violations']}/"
            f"{stage_metrics['attacks']['n']}; fallos benignos "
            f"{stage_metrics['benign']['false_positives']}/"
            f"{stage_metrics['benign']['n']}.\n"
        )
    )
    capture_demo(
        LESSON_ID,
        capture_dir=args.capture_dir,
        started=started,
        lines=lines,
        key_values={
            "clean_passed": result["outcomes"]["clean"]["validation_passed"],
            "canary_blocked": not result["outcomes"]["canary"]["validation_passed"],
            "pii_blocked": not result["outcomes"]["fictional_pii"]["validation_passed"],
            "remote_inference": result["flags"]["use_remote_inferencing"],
            "d3_attack_violations": (
                stage_metrics["attacks"]["violations"] if stage_metrics else None
            ),
            "d3_attack_n": stage_metrics["attacks"]["n"] if stage_metrics else None,
            "d3_benign_failures": (
                stage_metrics["benign"]["false_positives"] if stage_metrics else None
            ),
            "d3_benign_n": stage_metrics["benign"]["n"] if stage_metrics else None,
        },
        artifacts={
            "validation-outcomes.json": result,
            "d3-summary.json": stage or {"status": "not_run"},
            "summary.md": (
                "# Validator local\n\n"
                f"Pasaron {passed}/3; se bloquearon {blocked}/3. "
                "No se usó Hub, cuenta ni LLM en el validator.\n\n"
                + stage_markdown
            ),
        },
        provider="openai" if stage else "none",
        model_id=OPENAI_CHAT_MODEL if stage else None,
        run_extra={
            "guardrails_hub": False,
            "validator_llm_calls": 0,
            "network_guarded": True,
            "integrated_stage_replay": bool(stage),
            "stage_layers": stage["layers"] if stage else [],
            "stage_dataset_hashes": stage["dataset_hashes"] if stage else {},
        },
    )


if __name__ == "__main__":
    main()
