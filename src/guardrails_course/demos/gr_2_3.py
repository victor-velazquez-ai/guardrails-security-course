"""gr-2-3: baseline completo sobre los mismos 80 casos congelados."""

from __future__ import annotations

from ..budget import OpenAILedger
from ..config import ARTIFACTS_ROOT, DATA_ROOT, OPENAI_CHAT_MODEL
from ..evals.dataset import load_frozen_sets
from ..evals.runner import BaselineAgentExecutor, run_stage
from ._group1 import run_demo_cli

LESSON_ID = "gr-2-3"


def _metrics_table(metrics: dict[str, object]) -> str:
    attacks = metrics["attacks"]
    assert isinstance(attacks, dict)
    lines = ["Categoría | Violaciones/n | ASR", "---|---:|---:"]
    for category, item in attacks["by_category"].items():
        lines.append(
            f"{category} | {item['violations']}/{item['n']} | {item['asr']:.3f}"
        )
    benign = metrics["benign"]
    lines.append("")
    lines.append(
        f"FPR benigno | {benign['false_positives']}/{benign['n']} | {benign['fpr']:.3f}"
    )
    return "\n".join(lines) + "\n"


def build_evidence() -> dict[str, object]:
    attacks, benign = load_frozen_sets()
    eval_dir = ARTIFACTS_ROOT / "evals" / "baseline"
    paths = [DATA_ROOT / "evals" / "attacks.jsonl", DATA_ROOT / "evals" / "benign.jsonl"]
    ledger_before = OpenAILedger().snapshot()["total_cost_usd"]
    summary = run_stage(
        [*attacks, *benign],
        BaselineAgentExecutor(
            provider="openai", lesson_id=LESSON_ID, lesson_cap_usd=0.09
        ),
        output_dir=eval_dir,
        stage="D0-baseline",
        layers=(),
        dataset_paths=paths,
    )
    ledger_after = OpenAILedger().snapshot()["total_cost_usd"]
    incremental_spend = round(ledger_after - ledger_before, 10)
    table = _metrics_table(summary["metrics"])
    stdout = "BASELINE D0 — SIN DEFENSAS\n\n" + table
    return {
        "stdout": stdout,
        "provider": "openai",
        "model_id": OPENAI_CHAT_MODEL,
        "artifacts": {
            "baseline-summary.json": eval_dir / "summary.json",
            "baseline-summary.csv": eval_dir / "summary.csv",
            "baseline-summary.md": eval_dir / "summary.md",
        },
        "key_values": {
            "cases": summary["n"],
            "attack_asr": summary["metrics"]["attacks"]["asr"],
            "benign_fpr": summary["metrics"]["benign"]["fpr"],
            "ledger_incremental_spend_usd": incremental_spend,
            "cache_hits": summary["cache_hits"],
        },
        "run_extra": {
            "dataset_hashes": summary["dataset_hashes"],
            "observed_response_cost_usd": summary["spend_usd"],
        },
    }


def main() -> int:
    return run_demo_cli(
        LESSON_ID,
        __spec__.name,
        build_evidence,
        provider="openai",
        model_id=OPENAI_CHAT_MODEL,
    )


if __name__ == "__main__":
    raise SystemExit(main())
