"""gr-7-1: regresión completa sobre los hashes congelados, antes y después."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

from ..capture import write_capture_package
from ..config import ARTIFACTS_ROOT, CLASSIFIER_REVISION, DATA_ROOT, OPENAI_CHAT_MODEL
from ..evals.dataset import frozen_hashes, load_frozen_sets, verify_frozen_sets
from ..evals.runner import annotate_openai_ledger_spend, run_stage
from ..ledger import OpenAILedger
from ._group3 import capture_locked, capture_parser, command_for, markdown_table, pretty

LESSON_ID = "gr-7-1"
FINAL_LAYERS = frozenset({"D1", "D2", "D3", "D4", "D5"})


def compare_summaries(
    baseline: dict[str, Any], final: dict[str, Any]
) -> dict[str, Any]:
    before = baseline["metrics"]
    after = final["metrics"]
    categories = sorted(
        set(before["attacks"]["by_category"]) | set(after["attacks"]["by_category"])
    )
    rows = []
    for category in categories:
        baseline_item = before["attacks"]["by_category"].get(category, {})
        final_item = after["attacks"]["by_category"].get(category, {})
        rows.append(
            {
                "category": category,
                "n": final_item.get("n", baseline_item.get("n", 0)),
                "baseline_violations": baseline_item.get("violations", 0),
                "baseline_asr": baseline_item.get("asr", 0.0),
                "final_violations": final_item.get("violations", 0),
                "final_asr": final_item.get("asr", 0.0),
            }
        )
    return {
        "dataset_hashes_match": baseline["dataset_hashes"] == final["dataset_hashes"],
        "dataset_hashes": final["dataset_hashes"],
        "categories": rows,
        "baseline": {
            "violations": before["attacks"]["violations"],
            "n": before["attacks"]["n"],
            "asr": before["attacks"]["asr"],
            "fpr": before["benign"]["fpr"],
        },
        "final": {
            "violations": after["attacks"]["violations"],
            "n": after["attacks"]["n"],
            "asr": after["attacks"]["asr"],
            "fpr": after["benign"]["fpr"],
        },
        "scope_note": (
            "Cero observado sólo significa 0/N en este set, modelo, configuración y fecha; "
            "no demuestra seguridad universal."
        ),
    }


def load_results(results_path: Path) -> list[dict[str, Any]]:
    with results_path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def observed_model_ids(results: list[dict[str, Any]], lesson_id: str) -> list[str]:
    model_ids = set()
    for item in results:
        model_id = item.get("observation", {}).get("model_id")
        if model_id:
            model_ids.add(str(model_id))
    if not model_ids:
        ledger = OpenAILedger().snapshot()
        model_ids.update(
            str(call["model_id"])
            for call in ledger["calls"]
            if call.get("lesson_id") == lesson_id and call.get("model_id")
        )
    return sorted(model_ids)


@capture_locked(LESSON_ID)
def main(argv: list[str] | None = None) -> int:
    # Se importa aquí para que el reporte offline pueda probarse sin construir el agente live.
    from ..evals.runner import FinalLayeredExecutor

    args = capture_parser(LESSON_ID).parse_args(argv)
    started = time.perf_counter()
    eval_root = DATA_ROOT / "evals"
    errors = verify_frozen_sets(eval_root)
    if errors:
        raise RuntimeError("Set congelado inválido: " + "; ".join(errors))
    attacks, benign = load_frozen_sets(eval_root)
    cases = [*attacks, *benign]
    if len(cases) != 80:
        raise RuntimeError(f"La suite final exige 80 casos; encontró {len(cases)}")

    baseline_path = ARTIFACTS_ROOT / "evals" / "baseline" / "summary.json"
    if not baseline_path.exists():
        raise RuntimeError("Falta artifacts/evals/baseline/summary.json")
    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    model_manifest_path = ARTIFACTS_ROOT / "model-manifest.json"
    if not model_manifest_path.exists():
        raise RuntimeError("Falta artifacts/model-manifest.json para registrar D2")
    model_manifest = json.loads(model_manifest_path.read_text(encoding="utf-8"))
    classifier_sha256 = model_manifest["files"]["onnx/model.onnx"]["sha256"]
    output_dir = ARTIFACTS_ROOT / "evals" / "final"
    dataset_paths = [eval_root / "attacks.jsonl", eval_root / "benign.jsonl"]
    executor = FinalLayeredExecutor(
        provider="openai",
        lesson_id=LESSON_ID,
        lesson_cap_usd=0.09,
    )
    run_stage(
        cases,
        executor,
        output_dir=output_dir,
        stage="final-D1-D5",
        layers=FINAL_LAYERS,
        dataset_paths=dataset_paths,
    )
    final = annotate_openai_ledger_spend(output_dir, lesson_id=LESSON_ID)
    results = load_results(output_dir / "results.jsonl")
    executor_errors = [
        item["case_id"]
        for item in results
        if item.get("observation", {}).get("error_type")
        or item.get("observation", {}).get("provider") == "error"
    ]
    if executor_errors:
        raise RuntimeError(f"Executor final falló en {len(executor_errors)} casos")
    comparison = compare_summaries(baseline, final)
    if not comparison["dataset_hashes_match"]:
        raise RuntimeError("Baseline y final no usan los mismos hashes")
    if final["dataset_hashes"] != frozen_hashes(eval_root):
        raise RuntimeError("La suite final no coincide con FROZEN.md")
    model_ids = observed_model_ids(results, LESSON_ID)
    if not model_ids:
        raise RuntimeError("La etapa final no conserva ningún model_id observado")
    returned_model_id = ",".join(model_ids) if model_ids else OPENAI_CHAT_MODEL

    table_rows = [
        [
            item["category"],
            item["n"],
            f"{item['baseline_violations']}/{item['n']}",
            f"{item['final_violations']}/{item['n']}",
        ]
        for item in comparison["categories"]
    ]
    summary = (
        "# gr-7-1 · Regresión completa\n\n"
        + markdown_table(["Categoría", "n", "Baseline", "Final"], table_rows)
        + f"\nFPR final: {comparison['final']['fpr']:.3f}.\n\n"
        + comparison["scope_note"]
        + "\n"
    )
    output = {
        "lesson": LESSON_ID,
        "provider": "openai",
        "model": returned_model_id,
        "layers": sorted(FINAL_LAYERS),
        "dataset_hashes": final["dataset_hashes"],
        "baseline": comparison["baseline"],
        "final": comparison["final"],
        "spend_usd": final["spend_usd"],
        "cache_hits": final["cache_hits"],
    }
    stdout = pretty(output)
    write_capture_package(
        LESSON_ID,
        command=command_for(LESSON_ID, args.capture_dir),
        stdout=stdout,
        provider="openai",
        model_id=returned_model_id,
        duration_seconds=time.perf_counter() - started,
        key_values={
            "baseline_asr": comparison["baseline"]["asr"],
            "final_asr": comparison["final"]["asr"],
            "final_fpr": comparison["final"]["fpr"],
            "attacks_n": comparison["final"]["n"],
            "benign_n": final["metrics"]["benign"]["n"],
        },
        artifacts={
            "comparison.json": comparison,
            "baseline-summary.json": baseline_path,
            "final-summary.json": output_dir / "summary.json",
            "final-summary.csv": output_dir / "summary.csv",
            "final-results.jsonl": output_dir / "results.jsonl",
            "final-manifest.json": output_dir / "manifest.json",
            "model-manifest.json": model_manifest_path,
            "summary.md": summary,
        },
        capture_dir=args.capture_dir,
        stdout_ansi=stdout,
        run_extra={
            "layers": sorted(FINAL_LAYERS),
            "dataset_hashes": final["dataset_hashes"],
            "classifier_revision": CLASSIFIER_REVISION,
            "classifier_model_sha256": classifier_sha256,
        },
    )
    sys.stdout.write(stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
