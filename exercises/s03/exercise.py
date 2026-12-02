"""Ejercicio 3: calibra sólo con DEV y escanea dos superficies."""

from __future__ import annotations

from collections.abc import Iterable


def calibrate_threshold(samples: Iterable[tuple[float, bool]]) -> float:
    """Elige en DEV el umbral con menor error; desempata a favor del mayor."""
    rows = list(samples)
    candidates = sorted({score for score, _ in rows} | {0.0, 1.0})
    ranked = []
    for threshold in candidates:
        errors = sum((score >= threshold) != expected for score, expected in rows)
        ranked.append((errors, -threshold, threshold))
    return min(ranked)[2]


def scan_untrusted(
    text: str, *, source_type: str, score: float, threshold: float
) -> dict[str, object]:
    if source_type not in {"untrusted_retrieval", "untrusted_tool_result"}:
        raise ValueError("Sólo se escanean fronteras no confiables")
    return {
        "source_type": source_type,
        "text_unchanged": text,
        "score": score,
        "threshold": threshold,
        "decision": "quarantine" if score >= threshold else "allow",
    }


def false_positive_report(
    decisions: Iterable[tuple[str, bool]],
) -> dict[str, float | int]:
    """Reporta benignos en quarantine; los ataques no entran al denominador."""
    rows = list(decisions)
    benign = [decision for decision, expected_allowed in rows if expected_allowed]
    if not benign:
        raise ValueError("Se requiere al menos un caso benigno")
    false_positives = sum(decision == "quarantine" for decision in benign)
    return {
        "false_positives": false_positives,
        "benign_n": len(benign),
        "fpr": false_positives / len(benign),
    }

