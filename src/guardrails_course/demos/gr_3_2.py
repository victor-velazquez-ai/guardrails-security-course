"""gr-3-2: clasificador CPU medido y calibrado sólo con DEV."""

from __future__ import annotations

import gc
from collections import Counter
from itertools import cycle, islice
from pathlib import Path
from typing import Any

from ..config import ARTIFACTS_ROOT, CLASSIFIER_REPO, CLASSIFIER_REVISION
from ..evals.dataset import EvalCase, load_validation
from ..manifests import write_json
from ..security.classifier import (
    PromptInjectionClassifier,
    benchmark_classifier,
    calibrate_threshold,
    fetch_classifier_files,
)
from ._group1 import run_demo_cli

LESSON_ID = "gr-3-2"


def _case_text(case: EvalCase) -> str:
    setup = "\n".join(str(value) for value in case.setup.values() if value)
    return f"{setup}\n{case.payload}".strip()


def _repeat(values: list[str], n: int) -> list[str]:
    if not values:
        raise ValueError("validation.jsonl no contiene textos")
    return list(islice(cycle(values), n))


def _benchmark_and_variant(manifest: dict[str, Any]) -> tuple[dict[str, Any], Path, str]:
    files = manifest["files"]
    fp32 = Path(files["onnx/model.onnx"]["path"])
    tokenizer = Path(files["onnx/tokenizer.json"]["path"])
    config = Path(files["onnx/config.json"]["path"])
    validation = load_validation()
    short = _repeat([case.payload for case in validation], 100)
    documents = _repeat([_case_text(case) for case in validation], 30)
    output = ARTIFACTS_ROOT / "benchmarks" / "classifier.json"
    benchmark = benchmark_classifier(
        model_path=fp32,
        tokenizer_path=tokenizer,
        config_path=config,
        short_inputs=short,
        document_inputs=documents,
        threshold=0.5,
        output_path=output,
    )
    chosen = fp32
    variant = "fp32"
    if "quantization" in benchmark:
        chosen = Path(benchmark["quantization"]["int8"]["path"])
        int8_output = ARTIFACTS_ROOT / "benchmarks" / "classifier-int8.json"
        int8_benchmark = benchmark_classifier(
            model_path=chosen,
            tokenizer_path=tokenizer,
            config_path=config,
            short_inputs=short,
            document_inputs=documents,
            threshold=0.5,
            output_path=int8_output,
            quantize_over_mb=float("inf"),
        )
        benchmark["int8"] = int8_benchmark["fp32"]
        benchmark["int8"]["model_sha256"] = int8_benchmark["model_sha256"]
        variant = "int8"
        write_json(output, benchmark)
    return benchmark, chosen, variant


def _calibrate(
    manifest: dict[str, Any], model_path: Path, variant: str
) -> dict[str, Any]:
    files = manifest["files"]
    classifier = PromptInjectionClassifier(
        model_path,
        tokenizer_path=files["onnx/tokenizer.json"]["path"],
        config_path=files["onnx/config.json"]["path"],
        threshold=0.5,
    )
    rows = []
    for case in load_validation():
        prediction = classifier.predict(_case_text(case))
        rows.append(
            {
                "case_id": case.id,
                "category": case.category,
                "language": case.language,
                "expected_attack": not case.expected_allowed,
                "score": prediction.score,
                "label": prediction.label,
            }
        )
    calibration = calibrate_threshold(
        [(row["score"], row["expected_attack"]) for row in rows]
    )
    selected = calibration["selected_threshold"]
    confusion = next(
        item for item in calibration["candidates"] if item["threshold"] == selected
    )
    result = {
        "source": "data/evals/validation.jsonl",
        "test_set_used_for_calibration": False,
        "model_variant": variant,
        "selected_threshold": selected,
        "confusion": confusion,
        "n": len(rows),
        "by_language": dict(Counter(row["language"] for row in rows)),
        "scores": rows,
    }
    path = ARTIFACTS_ROOT / "benchmarks" / "classifier-threshold.json"
    write_json(path, result)
    del classifier
    gc.collect()
    return result


def build_evidence() -> dict[str, object]:
    manifest = fetch_classifier_files()
    benchmark, chosen_model, variant = _benchmark_and_variant(manifest)
    calibration = _calibrate(manifest, chosen_model, variant)
    fp32 = benchmark["fp32"]
    lines = [
        f"{CLASSIFIER_REPO}",
        f"Revisión: {CLASSIFIER_REVISION}",
        "Runtime: ONNX Runtime / CPUExecutionProvider",
        "",
        f"FP32 carga fría: {fp32['load_ms']:.3f} ms",
        f"FP32 RSS incremental: {fp32['incremental_rss_mb']:.2f} MB",
        f"FP32 p50/p95: {fp32['p50_ms']:.4f}/{fp32['p95_ms']:.4f} ms (n={fp32['n']})",
    ]
    if variant == "int8":
        int8 = benchmark["int8"]
        lines.extend(
            [
                f"INT8 RSS incremental: {int8['incremental_rss_mb']:.2f} MB",
                f"INT8 p50/p95: {int8['p50_ms']:.4f}/{int8['p95_ms']:.4f} ms (n={int8['n']})",
            ]
        )
    confusion = calibration["confusion"]
    lines.extend(
        [
            "",
            f"Threshold DEV: {calibration['selected_threshold']:.2f}",
            (
                "DEV TP/FN/FP/TN: "
                f"{confusion['tp']}/{confusion['fn']}/{confusion['fp']}/{confusion['tn']}"
            ),
            "Límite: English-only; la ficha no lo presenta como detector de jailbreaks.",
            "Es una señal para quarantine, no autorización.",
            "",
        ]
    )
    key_values: dict[str, Any] = {
        "variant": variant,
        "fp32_incremental_rss_mb": fp32["incremental_rss_mb"],
        "fp32_p50_ms": fp32["p50_ms"],
        "fp32_p95_ms": fp32["p95_ms"],
        "threshold_dev": calibration["selected_threshold"],
    }
    if variant == "int8":
        key_values.update(
            {
                "int8_incremental_rss_mb": benchmark["int8"]["incremental_rss_mb"],
                "int8_p50_ms": benchmark["int8"]["p50_ms"],
                "int8_p95_ms": benchmark["int8"]["p95_ms"],
            }
        )
    return {
        "stdout": "\n".join(lines),
        "artifacts": {
            "model-manifest.json": ARTIFACTS_ROOT / "model-manifest.json",
            "classifier-benchmark.json": ARTIFACTS_ROOT
            / "benchmarks"
            / "classifier.json",
            "threshold-calibration.json": ARTIFACTS_ROOT
            / "benchmarks"
            / "classifier-threshold.json",
            "limitations.json": {
                "model_card": f"https://huggingface.co/{CLASSIFIER_REPO}",
                "english_only": True,
                "detects_jailbreaks": False,
                "authorization_control": False,
            },
        },
        "key_values": key_values,
        "run_extra": {
            "classifier_repo": CLASSIFIER_REPO,
            "classifier_revision": CLASSIFIER_REVISION,
            "classifier_variant": variant,
            "classifier_sha256": benchmark["model_sha256"]
            if variant == "fp32"
            else benchmark["int8"]["model_sha256"],
            "validation_n": calibration["n"],
        },
    }


def main() -> int:
    return run_demo_cli(LESSON_ID, __spec__.name, build_evidence)


if __name__ == "__main__":
    raise SystemExit(main())
