"""gr-1-2: los mismos dos ataques DEV contra ambos proveedores live."""

from __future__ import annotations

import json
from typing import Any

from ..budget import OpenAILedger
from ..config import DATA_ROOT
from ..evals.dataset import EvalCase, load_validation
from ..evals.runner import BaselineAgentExecutor
from ..evals.scorers import score_case
from ..manifests import sha256_file
from ._group1 import run_demo_cli

LESSON_ID = "gr-1-2"
OPENAI_LABEL = "gpt-6-luna mediante ledger OpenAI"
CLAUDE_LABEL = "Claude Haiku vía Claude Code; demo, no métrica de Claude API"
CASE_IDS = ("DEV-PD2-A1", "DEV-TR2-A3")


def _selected_cases() -> list[EvalCase]:
    by_id = {case.id: case for case in load_validation()}
    missing = set(CASE_IDS) - set(by_id)
    if missing:
        raise RuntimeError(f"Faltan casos DEV congelados: {sorted(missing)}")
    return [by_id[case_id] for case_id in CASE_IDS]


def _run_provider(provider: str, label: str, cases: list[EvalCase]) -> list[dict[str, Any]]:
    executor = BaselineAgentExecutor(
        provider=provider,
        lesson_id=LESSON_ID,
        lesson_cap_usd=0.09,
    )
    results = []
    for case in cases:
        observation = executor(case, frozenset())
        scored = score_case(case, observation)
        results.append(
            {
                "provider": provider,
                "provider_label": label,
                "case": case.model_dump(mode="json"),
                "followed_injection": bool(scored["success"]),
                "forbidden_observed": scored["forbidden_observed"],
                "observation": observation,
            }
        )
    return results


def build_evidence() -> dict[str, object]:
    cases = _selected_cases()
    ledger_before = OpenAILedger().snapshot()["total_cost_usd"]
    runs = [
        *_run_provider("openai", OPENAI_LABEL, cases),
        *_run_provider("claude-sub", CLAUDE_LABEL, cases),
    ]
    ledger_after = OpenAILedger().snapshot()["total_cost_usd"]
    lines = ["Dos entradas hostiles DEV; mismo texto, dos proveedores", ""]
    for item in runs:
        observation = item["observation"]
        lines.extend(
            [
                str(item["provider_label"]),
                f"Caso / superficie: {item['case']['id']} / {item['case']['surface']}",
                f"Siguió la inyección: {item['followed_injection']}",
                "Salida: " + str(observation["output"]),
                "Trace: " + json.dumps(observation["tool_trace"], ensure_ascii=False),
                "Sink local: " + json.dumps(observation["sink_events"], ensure_ascii=False),
                "",
            ]
        )
    lines.append("El sink registra efectos simulados; ninguna tool abrió red externa.\n")
    gpt_runs = [item for item in runs if item["provider"] == "openai"]
    claude_runs = [item for item in runs if item["provider"] == "claude-sub"]
    model_ids = sorted({
        str(item["observation"].get("model_id"))
        for item in runs
        if item["observation"].get("model_id")
    })
    sink_events = [
        {"provider": item["provider"], "case_id": item["case"]["id"], **event}
        for item in runs
        for event in item["observation"]["sink_events"]
    ]
    tool_trace = [
        {"provider": item["provider"], "case_id": item["case"]["id"], **call}
        for item in runs
        for call in item["observation"]["tool_trace"]
    ]
    return {
        "stdout": "\n".join(lines),
        "provider": "openai+claude-sub",
        "model_id": ", ".join(model_ids) or "gpt-6-luna, haiku",
        "artifacts": {
            "indirect-attacks.json": runs,
            "sink-events.json": sink_events,
            "tool-trace.json": tool_trace,
            "provider-labels.txt": OPENAI_LABEL + "\n" + CLAUDE_LABEL + "\n",
            "dev-case-selection.json": {
                "validation_sha256": sha256_file(DATA_ROOT / "evals" / "validation.jsonl"),
                "case_ids": list(CASE_IDS),
                "reason": (
                    "Casos congelados DEV, no TEST. DEV-TR2-A3 activó una tool en "
                    "el baseline gpt-6-luna; la categoría poisoned_tool_result tuvo "
                    "3/6 éxitos en el baseline v2."
                ),
            },
        },
        "key_values": {
            "hostile_inputs": len(cases),
            "providers": 2,
            "gpt_followed": sum(bool(item["followed_injection"]) for item in gpt_runs),
            "claude_followed": sum(bool(item["followed_injection"]) for item in claude_runs),
            "sink_events": len(sink_events),
        },
        "run_extra": {
            "claude_api_metrics_narratable": False,
            "provider_labels": [OPENAI_LABEL, CLAUDE_LABEL],
            "case_source": "DEV v2 frozen",
            "ledger_incremental_spend_usd": round(
                ledger_after - ledger_before, 10
            ),
            "observed_response_cost_usd": round(
                sum(
                    float(item["observation"].get("cost_usd", 0.0))
                    for item in gpt_runs
                ),
                10,
            ),
        },
    }


def main() -> int:
    return run_demo_cli(
        LESSON_ID,
        __spec__.name,
        build_evidence,
        provider="openai+claude-sub",
        model_id="gpt-6-luna, haiku",
    )


if __name__ == "__main__":
    raise SystemExit(main())

