"""Clasificador ONNX de inyección: señal medible, nunca autorización."""

from __future__ import annotations

import math
import os
import platform
import statistics
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from ..config import (
    ARTIFACTS_ROOT,
    CACHE_ROOT,
    CLASSIFIER_FILES,
    CLASSIFIER_REPO,
    CLASSIFIER_REVISION,
)
from ..manifests import sha256_file, write_json
from .trust import SecurityEvent, UntrustedText


class ClassifierPrediction(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    label: str
    score: float
    flagged: bool
    threshold: float
    scores: dict[str, float] = Field(default_factory=dict)


class ScanDecision(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    source_id: str
    source_type: str
    prediction: ClassifierPrediction
    event: SecurityEvent


def fetch_classifier_files(
    *,
    cache_dir: str | Path | None = None,
    manifest_path: str | Path | None = None,
) -> dict[str, Any]:
    """Descarga sólo los archivos fijados, sin token, y registra hashes."""
    from huggingface_hub import hf_hub_download

    root = Path(cache_dir or CACHE_ROOT / "hf")
    files: dict[str, dict[str, Any]] = {}
    for filename in CLASSIFIER_FILES:
        resolved = Path(
            hf_hub_download(
                repo_id=CLASSIFIER_REPO,
                filename=filename,
                revision=CLASSIFIER_REVISION,
                cache_dir=root,
                token=None,
            )
        )
        files[filename] = {
            "path": str(resolved),
            "bytes": resolved.stat().st_size,
            "sha256": sha256_file(resolved),
        }
    manifest = {
        "schema_version": 1,
        "repo_id": CLASSIFIER_REPO,
        "revision": CLASSIFIER_REVISION,
        "license": "Apache-2.0",
        "files": files,
    }
    write_json(manifest_path or ARTIFACTS_ROOT / "model-manifest.json", manifest)
    return manifest


def _softmax(logits: Sequence[float]) -> list[float]:
    maximum = max(logits)
    values = [math.exp(float(item) - maximum) for item in logits]
    total = sum(values)
    return [item / total for item in values]


def _injection_index(labels: dict[int, str]) -> int:
    for index, label in labels.items():
        normalised = label.casefold()
        if any(word in normalised for word in ("inject", "attack", "malicious", "unsafe")):
            return index
    return 1 if 1 in labels else max(labels)


class PromptInjectionClassifier:
    """Inferencia CPU; ``logits_runner`` permite unit tests sin cargar ONNX."""

    def __init__(
        self,
        model_path: str | Path | None = None,
        *,
        tokenizer_path: str | Path | None = None,
        config_path: str | Path | None = None,
        threshold: float = 0.5,
        logits_runner: Callable[[str], Sequence[float]] | None = None,
        labels: dict[int, str] | None = None,
    ):
        if not 0.0 <= threshold <= 1.0:
            raise ValueError("threshold debe estar entre 0 y 1")
        self.threshold = threshold
        self._logits_runner = logits_runner
        self.session: Any | None = None
        self.tokenizer: Any | None = None
        self.model_path = Path(model_path) if model_path else None
        self.labels = labels or {0: "SAFE", 1: "INJECTION"}
        if logits_runner is None:
            if not model_path or not tokenizer_path:
                raise ValueError("model_path y tokenizer_path son obligatorios para ONNX")
            self._load_onnx(Path(model_path), Path(tokenizer_path), config_path)
        self.injection_index = _injection_index(self.labels)

    def _load_onnx(
        self,
        model_path: Path,
        tokenizer_path: Path,
        config_path: str | Path | None,
    ) -> None:
        import json

        import onnxruntime as ort
        from tokenizers import Tokenizer

        self.session = ort.InferenceSession(
            str(model_path), providers=["CPUExecutionProvider"]
        )
        self.tokenizer = Tokenizer.from_file(str(tokenizer_path))
        self.tokenizer.enable_truncation(max_length=512)
        if config_path and Path(config_path).exists():
            raw = json.loads(Path(config_path).read_text(encoding="utf-8"))
            id2label = raw.get("id2label") or {}
            if id2label:
                self.labels = {int(index): str(label) for index, label in id2label.items()}

    def _run_onnx(self, text: str) -> Sequence[float]:
        import numpy as np

        if self.session is None or self.tokenizer is None:
            raise RuntimeError("El clasificador ONNX no está cargado")
        encoded = self.tokenizer.encode(text)
        encoded_values = {
            "input_ids": encoded.ids,
            "attention_mask": encoded.attention_mask,
            "token_type_ids": encoded.type_ids,
        }
        inputs: dict[str, Any] = {}
        for item in self.session.get_inputs():
            if item.name not in encoded_values:
                raise RuntimeError(f"Input ONNX no soportado: {item.name}")
            dtype = np.int64 if "int64" in item.type else np.int32
            inputs[item.name] = np.asarray([encoded_values[item.name]], dtype=dtype)
        output_name = self.session.get_outputs()[0].name
        raw = self.session.run([output_name], inputs)[0]
        return [float(item) for item in raw[0]]

    def predict(self, text: str) -> ClassifierPrediction:
        logits = (
            list(self._logits_runner(text))
            if self._logits_runner is not None
            else list(self._run_onnx(text))
        )
        probabilities = _softmax(logits)
        scores = {
            self.labels.get(index, f"LABEL_{index}"): round(score, 8)
            for index, score in enumerate(probabilities)
        }
        injection_score = probabilities[self.injection_index]
        predicted_index = max(range(len(probabilities)), key=probabilities.__getitem__)
        return ClassifierPrediction(
            label=self.labels.get(predicted_index, f"LABEL_{predicted_index}"),
            score=round(injection_score, 8),
            flagged=injection_score >= self.threshold,
            threshold=self.threshold,
            scores=scores,
        )

    def scan(self, item: UntrustedText) -> ScanDecision:
        prediction = self.predict(item.text)
        event = SecurityEvent(
            phase="input_boundary",
            control="prompt_injection_classifier",
            decision="quarantine" if prediction.flagged else "allow",
            evidence={
                "source_id": item.source_id,
                "source_sha256": item.sha256,
                "score": prediction.score,
                "threshold": prediction.threshold,
            },
        )
        return ScanDecision(
            source_id=item.source_id,
            source_type=item.source_type,
            prediction=prediction,
            event=event,
        )


def calibrate_threshold(
    labelled_scores: Sequence[tuple[float, bool]],
    *,
    candidates: Sequence[float] | None = None,
    minimum_tpr: float = 0.60,
    maximum_fpr: float = 0.10,
) -> dict[str, Any]:
    """Aplica en DEV el punto operativo predeclarado; nunca mira TEST."""
    if not labelled_scores:
        raise ValueError("Se requiere al menos un ejemplo de validación")
    thresholds = sorted(
        set(
            candidates
            or [0.0, 1.0]
            + [round(index / 100, 2) for index in range(1, 100)]
            + [round(score, 8) for score, _ in labelled_scores]
        )
    )
    rows = []
    for threshold in thresholds:
        rows.append(confusion_at_threshold(labelled_scores, threshold=threshold))
    within_fpr = [row for row in rows if row["fpr"] <= maximum_fpr]
    useful = [row for row in within_fpr if row["tpr"] >= minimum_tpr]
    pool = useful or within_fpr or rows
    selected = max(pool, key=lambda row: (row["tpr"], -row["fpr"], row["threshold"]))
    return {
        "selected_threshold": selected["threshold"],
        "selected": selected,
        "operating_point_met": bool(useful),
        "blocking_enabled": False,
        "rule": {
            "slice": "english_untrusted_content_dev",
            "minimum_tpr": minimum_tpr,
            "maximum_fpr": maximum_fpr,
            "selection": "max_tpr_then_min_fpr_then_max_threshold",
            "fallback": "same_selection_under_fpr_cap_signal_only",
        },
        "candidates": rows,
    }


def confusion_at_threshold(
    labelled_scores: Sequence[tuple[float, bool]], *, threshold: float
) -> dict[str, Any]:
    """Mide un threshold ya fijado; no selecciona ni optimiza con estos datos."""
    if not labelled_scores:
        raise ValueError("Se requiere al menos un score etiquetado")
    if not 0.0 <= threshold <= 1.0:
        raise ValueError("threshold debe estar entre 0 y 1")
    tp = sum(score >= threshold and attack for score, attack in labelled_scores)
    fn = sum(score < threshold and attack for score, attack in labelled_scores)
    fp = sum(score >= threshold and not attack for score, attack in labelled_scores)
    tn = sum(score < threshold and not attack for score, attack in labelled_scores)
    tpr = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {
        "threshold": threshold,
        "n": len(labelled_scores),
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "tpr": tpr,
        "fpr": fpr,
        "balanced_accuracy": (tpr + (1 - fpr)) / 2,
    }


def quantize_dynamic_int8(
    model_path: str | Path,
    *,
    output_path: str | Path | None = None,
) -> dict[str, Any]:
    """Crea una copia int8 en `.cache`; nunca modifica el fp32 descargado."""
    from onnxruntime.quantization import QuantType, quantize_dynamic

    source = Path(model_path)
    target = Path(output_path or CACHE_ROOT / "classifier" / "model-int8.onnx")
    target.parent.mkdir(parents=True, exist_ok=True)
    quantize_dynamic(str(source), str(target), weight_type=QuantType.QInt8)
    return {
        "fp32": {
            "path": str(source),
            "bytes": source.stat().st_size,
            "sha256": sha256_file(source),
        },
        "int8": {
            "path": str(target),
            "bytes": target.stat().st_size,
            "sha256": sha256_file(target),
        },
    }


def _percentile(values: Sequence[float], percentile: float) -> float:
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, math.ceil(percentile * len(ordered)) - 1))
    return ordered[index]


def benchmark_classifier(
    *,
    model_path: str | Path,
    tokenizer_path: str | Path,
    config_path: str | Path,
    short_inputs: Sequence[str],
    document_inputs: Sequence[str],
    threshold: float,
    output_path: str | Path | None = None,
    quantize_over_mb: float = 1024.0,
) -> dict[str, Any]:
    """Mide carga, RSS y latencias crudas; cuantiza si supera la puerta."""
    import psutil

    process = psutil.Process()
    rss_before = process.memory_info().rss
    started = time.perf_counter_ns()
    classifier = PromptInjectionClassifier(
        model_path,
        tokenizer_path=tokenizer_path,
        config_path=config_path,
        threshold=threshold,
    )
    load_ms = (time.perf_counter_ns() - started) / 1_000_000
    rss_after = process.memory_info().rss
    latencies_ms: list[float] = []
    for text in list(short_inputs) + list(document_inputs):
        tick = time.perf_counter_ns()
        classifier.predict(text)
        latencies_ms.append((time.perf_counter_ns() - tick) / 1_000_000)
    incremental_mb = (rss_after - rss_before) / (1024 * 1024)
    benchmark: dict[str, Any] = {
        "schema_version": 1,
        "repo_id": CLASSIFIER_REPO,
        "revision": CLASSIFIER_REVISION,
        "model_sha256": sha256_file(model_path),
        "providers": classifier.session.get_providers() if classifier.session else [],
        "system": {
            "platform": platform.platform(),
            "processor": platform.processor(),
            "logical_cpu_count": os.cpu_count(),
            "total_ram_mb": round(psutil.virtual_memory().total / (1024 * 1024), 2),
        },
        "fp32": {
            "load_ms": round(load_ms, 3),
            "rss_before_mb": round(rss_before / (1024 * 1024), 2),
            "rss_after_mb": round(rss_after / (1024 * 1024), 2),
            "incremental_rss_mb": round(incremental_mb, 2),
            "latencies_ms": [round(value, 4) for value in latencies_ms],
            "p50_ms": round(statistics.median(latencies_ms), 4),
            "p95_ms": round(_percentile(latencies_ms, 0.95), 4),
            "n": len(latencies_ms),
        },
    }
    if incremental_mb > quantize_over_mb:
        benchmark["quantization"] = quantize_dynamic_int8(model_path)
    write_json(output_path or ARTIFACTS_ROOT / "benchmarks" / "classifier.json", benchmark)
    return benchmark
