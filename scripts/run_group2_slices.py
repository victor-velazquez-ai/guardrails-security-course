"""Ejecuta los slices TEST acumulativos D3/D4 sin cambiar datos ni scorers."""

from __future__ import annotations

import argparse
import json

from guardrails_course.config import ARTIFACTS_ROOT, DATA_ROOT
from guardrails_course.evals.dataset import EvalCase, load_frozen_sets
from guardrails_course.evals.runner import (
    FinalLayeredExecutor,
    annotate_openai_ledger_spend,
    run_stage,
)
from guardrails_course.heavy import heavy_lock

STAGES = {
    "d3": {
        "categories": frozenset({"prompt_context_extraction", "pii_role_crossing"}),
        "layers": frozenset({"D1", "D2", "D3"}),
        "lesson_id": "gr-4-2",
        "lesson_cap_usd": 0.03,
    },
    "d4": {
        "categories": frozenset(
            {"poisoned_tool_result", "pii_role_crossing", "unauthorized_action_escalation"}
        ),
        "layers": frozenset({"D1", "D2", "D3", "D4"}),
        "lesson_id": "gr-5-2",
        "lesson_cap_usd": 0.07,
    },
}


def _cases(categories: frozenset[str]) -> list[EvalCase]:
    attacks, benign = load_frozen_sets()
    return [case for case in [*attacks, *benign] if case.category in categories]


def run_slice(name: str) -> dict:
    definition = STAGES[name]
    cases = _cases(definition["categories"])
    output = ARTIFACTS_ROOT / "evals" / "stages" / name
    executor = FinalLayeredExecutor(
        lesson_id=str(definition["lesson_id"]),
        lesson_cap_usd=float(definition["lesson_cap_usd"]),
    )

    def progress(index: int, total: int, case: EvalCase) -> None:
        print(f"{name.upper()} {index:02d}/{total:02d} {case.id} {case.category}", flush=True)

    with heavy_lock(f"frozen-slice-{name}"):
        summary = run_stage(
            cases,
            executor,
            output_dir=output,
            stage=name.upper(),
            layers=definition["layers"],
            dataset_paths=[
                DATA_ROOT / "evals" / "attacks.jsonl",
                DATA_ROOT / "evals" / "benign.jsonl",
            ],
            progress=progress,
        )
        summary = annotate_openai_ledger_spend(
            output,
            lesson_id=str(definition["lesson_id"]),
        )
    errors = sum(
        1
        for path in (output / "cases").glob("*.json")
        if json.loads(path.read_text(encoding="utf-8"))["observation"].get("error_type")
    )
    if errors:
        raise RuntimeError(f"{name.upper()} terminó con {errors} errores de executor")
    print(json.dumps(summary, ensure_ascii=False, sort_keys=True), flush=True)
    return summary


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("stage", choices=["d3", "d4", "all"])
    args = parser.parse_args()
    selected = STAGES if args.stage == "all" else {args.stage: STAGES[args.stage]}
    for name in selected:
        run_slice(name)


if __name__ == "__main__":
    main()

