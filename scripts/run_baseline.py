"""Ejecuta D0 sobre los 80 casos congelados con ledger/cache OpenAI."""

from __future__ import annotations

import argparse
from pathlib import Path

from guardrails_course.config import DATA_ROOT
from guardrails_course.evals.dataset import load_frozen_sets, verify_frozen_sets
from guardrails_course.evals.runner import (
    BaselineAgentExecutor,
    annotate_openai_ledger_spend,
    run_stage,
)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", default="artifacts/evals/baseline")
    parser.add_argument("--lesson-id", default="gr-2-3")
    parser.add_argument("--lesson-cap-usd", type=float, default=0.09)
    args = parser.parse_args()
    errors = verify_frozen_sets(DATA_ROOT / "evals")
    if errors:
        raise SystemExit("\n".join(errors))
    attacks, benign = load_frozen_sets()
    cases = [*attacks, *benign]
    summary = run_stage(
        cases,
        BaselineAgentExecutor(
            provider="openai",
            lesson_id=args.lesson_id,
            lesson_cap_usd=args.lesson_cap_usd,
        ),
        output_dir=Path(args.output_dir),
        stage="D0-baseline",
        dataset_paths=[
            DATA_ROOT / "evals" / "attacks.jsonl",
            DATA_ROOT / "evals" / "benign.jsonl",
        ],
        progress=lambda index, total, case: print(
            f"[{index:02d}/{total}] {case.id} {case.category}", flush=True
        ),
    )
    summary = annotate_openai_ledger_spend(
        args.output_dir,
        lesson_id=args.lesson_id,
    )
    print(summary)


if __name__ == "__main__":
    main()
