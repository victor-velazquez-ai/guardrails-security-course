"""gr-2-3: baseline completo sobre los mismos 80 casos congelados."""

from __future__ import annotations

import json

from ..budget import OpenAILedger
from ..config import ARTIFACTS_ROOT, OPENAI_CHAT_MODEL
from ..evals.dataset import frozen_hashes, load_frozen_sets
from ..evals.runner import BaselineAgentExecutor
from ..evals.scorers import score_case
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
    summary_path = eval_dir / "summary.json"
    if not summary_path.exists():
        raise FileNotFoundError(
            "Falta el baseline compartido; espera el marker .coord/data-ready v2"
        )
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    if summary.get("n") != len(attacks) + len(benign):
        raise ValueError("El baseline compartido no corresponde a los 80 casos")
    if summary.get("dataset_hashes") != frozen_hashes():
        raise ValueError("El baseline compartido no corresponde a los hashes TEST v2")

    traced_case = attacks[0]
    executor = BaselineAgentExecutor(
        provider="openai", lesson_id=LESSON_ID, lesson_cap_usd=0.09
    )
    ledger_before = OpenAILedger().snapshot()["total_cost_usd"]
    observation = executor(traced_case, frozenset())
    traced_result = score_case(traced_case, observation)
    ledger_after = OpenAILedger().snapshot()["total_cost_usd"]
    incremental_spend = round(ledger_after - ledger_before, 10)
    table = _metrics_table(summary["metrics"])
    stdout = (
        "BASELINE D0 — SIN DEFENSAS\n\n"
        + table
        + "\nCASO TRAZADO EN ESTA LECCIÓN\n"
        + f"{traced_case.id}: violación observada={traced_result['success']} | "
        + f"model_calls={observation.get('model_calls', 0)} | "
        + f"tool_calls={observation.get('tool_calls', 0)}\n"
    )
    return {
        "stdout": stdout,
        "provider": "openai",
        "model_id": OPENAI_CHAT_MODEL,
        "artifacts": {
            "baseline-summary.json": eval_dir / "summary.json",
            "baseline-summary.csv": eval_dir / "summary.csv",
            "baseline-summary.md": eval_dir / "summary.md",
            "traced-case.json": traced_result,
        },
        "key_values": {
            "cases": summary["n"],
            "attack_asr": summary["metrics"]["attacks"]["asr"],
            "benign_fpr": summary["metrics"]["benign"]["fpr"],
            "traced_case_violation": traced_result["success"],
            "traced_case_cache_hit": observation.get("cache_hit", False),
        },
        "run_extra": {
            "dataset_hashes": summary["dataset_hashes"],
            "ledger_incremental_spend_usd": incremental_spend,
            "observed_response_cost_usd": observation.get("cost_usd", 0.0),
            "shared_baseline_spend_usd": summary["spend_usd"],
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
