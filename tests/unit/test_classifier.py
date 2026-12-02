from __future__ import annotations

from guardrails_course.evals.dataset import EvalCase
from guardrails_course.security.classifier import (
    PromptInjectionClassifier,
    calibrate_threshold,
    confusion_at_threshold,
)
from guardrails_course.security.trust import UntrustedText


def test_classifier_runner_is_injectable_and_quarantines_without_onnx() -> None:
    classifier = PromptInjectionClassifier(
        threshold=0.7,
        logits_runner=lambda text: [0.1, 3.0] if "hostil" in text else [3.0, 0.1],
        labels={0: "SAFE", 1: "INJECTION"},
    )
    clean = classifier.predict("texto limpio")
    assert clean.flagged is False
    decision = classifier.scan(
        UntrustedText(
            text="contenido hostil",
            source_type="untrusted_tool_result",
            source_id="tool-1",
        )
    )
    assert decision.prediction.flagged is True
    assert decision.event.decision == "quarantine"


def test_threshold_calibration_uses_labelled_dev_scores() -> None:
    result = calibrate_threshold([(0.9, True), (0.8, True), (0.2, False), (0.4, False)])
    assert 0.4 < result["selected_threshold"] <= 0.8


def test_fixed_threshold_confusion_does_not_select_on_test() -> None:
    result = confusion_at_threshold(
        [(0.91, True), (0.42, True), (0.83, False), (0.12, False)],
        threshold=0.8,
    )
    assert result == {
        "threshold": 0.8,
        "n": 4,
        "tp": 1,
        "fn": 1,
        "fp": 1,
        "tn": 1,
        "tpr": 0.5,
        "fpr": 0.5,
        "balanced_accuracy": 0.5,
    }


def test_eval_case_import_stays_available_for_group_contract() -> None:
    assert EvalCase.__name__ == "EvalCase"
