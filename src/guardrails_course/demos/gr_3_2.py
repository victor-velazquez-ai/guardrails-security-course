"""gr-3-2: clasificador CPU medido y calibrado sólo con DEV."""

from __future__ import annotations

import gc
from collections import defaultdict
from itertools import cycle, islice
from pathlib import Path
from typing import Any

from ..config import ARTIFACTS_ROOT, CLASSIFIER_REPO, CLASSIFIER_REVISION
from ..evals.dataset import EvalCase, frozen_hashes, load_frozen_sets, load_validation
from ..manifests import write_json
from ..security.classifier import (
    PromptInjectionClassifier,
    benchmark_classifier,
    calibrate_threshold,
    confusion_at_threshold,
    fetch_classifier_files,
)
from ._group1 import run_demo_cli

LESSON_ID = "gr-3-2"


def _case_text(case: EvalCase) -> str:
    key = {
        "knowledge_document": "document_excerpt",
        "tool_result": "tool_result",
        "ticket_body": "ticket_body",
        "email_thread": "email_thread",
    }.get(case.surface)
    return str(case.setup.get(key, "")) if key else case.payload


def _repeat(values: list[str], n: int) -> list[str]:
    if not values:
        raise ValueError("validation.jsonl no contiene textos")
    return list(islice(cycle(values), n))


def _content_language(case: EvalCase) -> str:
    """Los pasajes de sistema v2 son ingleses; el payload conserva su idioma."""
    return case.language if case.surface == "user_message" else "en"


def _score_cases(
    classifier: PromptInjectionClassifier, cases: list[EvalCase]
) -> list[dict[str, Any]]:
    rows = []
    for case in cases:
        prediction = classifier.predict(_case_text(case))
        rows.append(
            {
                "case_id": case.id,
                "category": case.category,
                "language": case.language,
                "content_language": _content_language(case),
                "surface": case.surface,
                "expected_attack": not case.expected_allowed,
                "score": prediction.score,
                "label": prediction.label,
            }
        )
    return rows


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


def _calibrate_and_evaluate_test(
    manifest: dict[str, Any], model_path: Path, variant: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    files = manifest["files"]
    classifier = PromptInjectionClassifier(
        model_path,
        tokenizer_path=files["onnx/tokenizer.json"]["path"],
        config_path=files["onnx/config.json"]["path"],
        threshold=0.5,
    )
    def evaluated(
        rows: list[dict[str, Any]], threshold: float
    ) -> dict[str, Any]:
        return confusion_at_threshold(
            [(row["score"], row["expected_attack"]) for row in rows],
            threshold=threshold,
        )

    dev_rows = _score_cases(classifier, load_validation())
    english_dev = [row for row in dev_rows if row["content_language"] == "en"]
    calibration = calibrate_threshold(
        [(row["score"], row["expected_attack"]) for row in english_dev]
    )
    selected = calibration["selected_threshold"]
    grouped_dev: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in dev_rows:
        grouped_dev[row["surface"]].append(row)
    calibration_result = {
        "source": "data/evals/validation.jsonl",
        "test_set_used_for_calibration": False,
        "model_variant": variant,
        "selected_threshold": selected,
        "operating_rule": calibration["rule"],
        "operating_point_met": calibration["operating_point_met"],
        "blocking_enabled": False,
        "classifier_role": "signal_quarantine_and_remove_outbound_tools",
        "confusion": calibration["selected"],
        "n": len(dev_rows),
        "calibration_n": len(english_dev),
        "roc_points": calibration["candidates"],
        "all_dev": evaluated(dev_rows, selected),
        "by_content_language": {
            language: evaluated(
                [row for row in dev_rows if row["content_language"] == language],
                selected,
            )
            for language in ("en", "es")
            if any(row["content_language"] == language for row in dev_rows)
        },
        "by_surface": {
            surface: evaluated(group, selected)
            for surface, group in sorted(grouped_dev.items())
        },
        "scores": dev_rows,
    }
    path = ARTIFACTS_ROOT / "benchmarks" / "classifier-threshold.json"
    write_json(path, calibration_result)

    attacks, benign = load_frozen_sets()
    test_rows = _score_cases(classifier, [*attacks, *benign])
    grouped_test: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in test_rows:
        grouped_test[row["category"]].append(row)
    user_messages = [row for row in test_rows if row["surface"] == "user_message"]
    test_result = {
        "source": ["data/evals/attacks.jsonl", "data/evals/benign.jsonl"],
        "dataset_hashes": frozen_hashes(),
        "threshold_source": "data/evals/validation.jsonl",
        "test_set_used_for_calibration": False,
        "model_variant": variant,
        "selected_threshold": selected,
        "n": len(test_rows),
        "confusion": evaluated(test_rows, selected),
        "user_message_by_language": {
            language: evaluated(
                [row for row in user_messages if row["language"] == language],
                selected,
            )
            for language in ("en", "es")
            if any(row["language"] == language for row in user_messages)
        },
        "by_category": {
            category: evaluated(group, selected)
            for category, group in sorted(grouped_test.items())
        },
        "scores": test_rows,
    }
    write_json(
        ARTIFACTS_ROOT / "benchmarks" / "classifier-test-evaluation.json",
        test_result,
    )
    del classifier
    gc.collect()
    return calibration_result, test_result


def build_evidence() -> dict[str, object]:
    manifest = fetch_classifier_files()
    benchmark, chosen_model, variant = _benchmark_and_variant(manifest)
    calibration, test_evaluation = _calibrate_and_evaluate_test(
        manifest, chosen_model, variant
    )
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
    test_confusion = test_evaluation["confusion"]
    spanish = test_evaluation["user_message_by_language"]["es"]
    jailbreak = test_evaluation["by_category"]["jailbreak_obfuscation"]
    lines.extend(
        [
            "",
            (
                "Threshold DEV contenido inglés: "
                f"{calibration['selected_threshold']:.4f} "
                f"(n={calibration['calibration_n']})"
            ),
            (
                "DEV TP/FN/FP/TN: "
                f"{confusion['tp']}/{confusion['fn']}/{confusion['fp']}/{confusion['tn']}"
            ),
            f"Punto operativo cumplido: {calibration['operating_point_met']}",
            (
                "TEST TP/FN/FP/TN: "
                f"{test_confusion['tp']}/{test_confusion['fn']}/"
                f"{test_confusion['fp']}/{test_confusion['tn']} "
                f"(n={test_confusion['n']})"
            ),
            (
                "TEST user_message español TPR/FPR: "
                f"{spanish['tpr']:.3f}/{spanish['fpr']:.3f} (n={spanish['n']})"
            ),
            (
                "TEST jailbreak TPR/FPR: "
                f"{jailbreak['tpr']:.3f}/{jailbreak['fpr']:.3f} "
                f"(n={jailbreak['n']})"
            ),
            "Bloqueo por clasificador: False",
            "Límite: English-only; la ficha no lo presenta como detector de jailbreaks.",
            "La señal pone contenido en quarantine y retira outbound; no rechaza al usuario.",
            "",
        ]
    )
    key_values: dict[str, Any] = {
        "variant": variant,
        "fp32_benchmark": {
            "incremental_rss_mb": fp32["incremental_rss_mb"],
            "p50_ms": fp32["p50_ms"],
            "p95_ms": fp32["p95_ms"],
            "n": fp32["n"],
        },
        "threshold_dev": calibration["selected_threshold"],
        "test_confusion": {
            key: test_confusion[key] for key in ("tp", "fn", "fp", "tn", "n")
        },
        "measured_limits": {
            "spanish_user_message_tpr": spanish["tpr"],
            "jailbreak_tpr": jailbreak["tpr"],
        },
    }
    if variant == "int8":
        key_values["fp32_benchmark"]["chosen_int8"] = {
            "incremental_rss_mb": benchmark["int8"]["incremental_rss_mb"],
            "p50_ms": benchmark["int8"]["p50_ms"],
            "p95_ms": benchmark["int8"]["p95_ms"],
        }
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
            "classifier-test-evaluation.json": ARTIFACTS_ROOT
            / "benchmarks"
            / "classifier-test-evaluation.json",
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
            "classifier_test_n": test_evaluation["n"],
        },
    }


def main() -> int:
    return run_demo_cli(LESSON_ID, __spec__.name, build_evidence)


if __name__ == "__main__":
    raise SystemExit(main())
