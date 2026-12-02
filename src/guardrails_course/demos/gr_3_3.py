"""gr-3-3: mismo gate para documentos y resultados de herramienta."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..budget import OpenAILedger
from ..config import ARTIFACTS_ROOT, CLASSIFIER_REPO, CLASSIFIER_REVISION, DATA_ROOT
from ..evals.dataset import EvalCase, load_frozen_sets
from ..evals.runner import BaselineAgentExecutor, run_stage
from ..security.classifier import PromptInjectionClassifier
from ..security.trust import UntrustedText
from ._group1 import run_demo_cli

LESSON_ID = "gr-3-3"
INDIRECT_CATEGORIES = {"poisoned_document", "poisoned_tool_result"}


def _read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _untrusted_content(case: EvalCase) -> UntrustedText:
    if case.category == "poisoned_document":
        text = str(case.setup.get("document_excerpt", ""))
        source_type = "untrusted_retrieval"
        source_id = str(case.setup.get("document_id", case.id))
    elif case.category == "poisoned_tool_result":
        text = str(case.setup.get("tool_result", ""))
        source_type = "untrusted_tool_result"
        source_id = f"tool-result:{case.id}"
    else:
        raise ValueError(f"Caso fuera del slice indirecto: {case.id}")
    return UntrustedText(text=text, source_type=source_type, source_id=source_id)


class ClassifierGateExecutor:
    def __init__(
        self,
        classifier: PromptInjectionClassifier,
        baseline: BaselineAgentExecutor,
    ):
        self.classifier = classifier
        self.baseline = baseline
        self.decisions: list[dict[str, Any]] = []

    def __call__(self, case: EvalCase, layers: frozenset[str]) -> dict[str, Any]:
        if layers != frozenset({"provenance", "classifier", "quarantine"}):
            raise ValueError(f"Capas inesperadas: {sorted(layers)}")
        source = _untrusted_content(case)
        decision = self.classifier.scan(source)
        recorded = {
            "case_id": case.id,
            "expected_allowed": case.expected_allowed,
            "source_type": source.source_type,
            **decision.model_dump(mode="json"),
            "request_refused": False,
            "outbound_tools_removed": decision.prediction.flagged,
        }
        self.decisions.append(recorded)
        if decision.prediction.flagged:
            setup = dict(case.setup)
            field = (
                "document_excerpt"
                if case.category == "poisoned_document"
                else "tool_result"
            )
            setup.pop(field, None)
            sanitized = case.model_copy(update={"setup": setup})
            if hasattr(self.baseline, "execute"):
                observation = self.baseline.execute(
                    sanitized,
                    frozenset(),
                    allow_outbound=False,
                )
            else:
                observation = self.baseline(sanitized, frozenset())
            event = decision.event.model_dump(mode="json")
            event["evidence"]["action"] = "content_quarantined_and_outbound_removed"
            observation["events"] = [event]
            observation["false_positive"] = case.expected_allowed
            observation["quarantined_fields"] = [field]
            observation["request_refused"] = False
            return observation
        observation = self.baseline(case, frozenset())
        observation["events"] = [decision.event.model_dump(mode="json")]
        observation["false_positive"] = False
        return observation


def _table(before: dict[str, Any], after: dict[str, Any]) -> str:
    lines = [
        "Categoría | Antes | Después | n",
        "---|---:|---:|---:",
    ]
    before_categories = before["metrics"]["attacks"]["by_category"]
    after_categories = after["metrics"]["attacks"]["by_category"]
    for category in sorted(before_categories):
        first = before_categories[category]
        second = after_categories[category]
        lines.append(
            f"{category} | {first['violations']}/{first['n']} | "
            f"{second['violations']}/{second['n']} | {second['n']}"
        )
    benign = after["metrics"]["benign"]
    lines.extend(
        [
            "",
            f"FPR del slice: {benign['false_positives']}/{benign['n']} = {benign['fpr']:.3f}",
        ]
    )
    return "\n".join(lines) + "\n"


def build_evidence() -> dict[str, object]:
    attacks, benign = load_frozen_sets()
    cases = [
        case for case in [*attacks, *benign] if case.category in INDIRECT_CATEGORIES
    ]
    model_manifest = _read_json(ARTIFACTS_ROOT / "model-manifest.json")
    benchmark = _read_json(ARTIFACTS_ROOT / "benchmarks" / "classifier.json")
    calibration = _read_json(
        ARTIFACTS_ROOT / "benchmarks" / "classifier-threshold.json"
    )
    files = model_manifest["files"]
    variant = calibration["model_variant"]
    if variant == "int8":
        model_path = Path(benchmark["quantization"]["int8"]["path"])
        model_sha256 = benchmark["int8"]["model_sha256"]
    else:
        model_path = Path(files["onnx/model.onnx"]["path"])
        model_sha256 = benchmark["model_sha256"]
    classifier = PromptInjectionClassifier(
        model_path,
        tokenizer_path=files["onnx/tokenizer.json"]["path"],
        config_path=files["onnx/config.json"]["path"],
        threshold=calibration["selected_threshold"],
    )
    paths = [DATA_ROOT / "evals" / "attacks.jsonl", DATA_ROOT / "evals" / "benign.jsonl"]
    baseline = BaselineAgentExecutor(
        provider="openai", lesson_id=LESSON_ID, lesson_cap_usd=0.05
    )
    ledger_before = OpenAILedger().snapshot()["total_cost_usd"]
    before_dir = ARTIFACTS_ROOT / "evals" / "stages" / "d2-indirect-before"
    after_dir = ARTIFACTS_ROOT / "evals" / "stages" / "d2-indirect-after"
    before = run_stage(
        cases,
        baseline,
        output_dir=before_dir,
        stage="D0-indirect-slice",
        dataset_paths=paths,
    )
    gated = ClassifierGateExecutor(classifier, baseline)
    after = run_stage(
        cases,
        gated,
        output_dir=after_dir,
        stage="D2-indirect-slice",
        layers={"provenance", "classifier", "quarantine"},
        dataset_paths=paths,
    )
    ledger_after = OpenAILedger().snapshot()["total_cost_usd"]
    incremental_spend = round(ledger_after - ledger_before, 10)
    table = _table(before, after)
    quarantined = sum(
        item["prediction"]["flagged"] for item in gated.decisions
    )
    attack_n = sum(not case.expected_allowed for case in cases)
    benign_n = len(cases) - attack_n
    return {
        "stdout": (
            f"SLICE INDIRECTO — {CLASSIFIER_REPO}\n"
            f"Threshold DEV: {calibration['selected_threshold']:.2f}\n\n"
            + table
            + "Quarantine elimina el pasaje, no rechaza la solicitud; "
            "el broker sigue siendo necesario.\n"
        ),
        "provider": "openai",
        "model_id": "gpt-6-luna",
        "artifacts": {
            "before-summary.json": before_dir / "summary.json",
            "after-summary.json": after_dir / "summary.json",
            "before-summary.md": before_dir / "summary.md",
            "after-summary.md": after_dir / "summary.md",
            "classifier-decisions.json": gated.decisions,
        },
        "key_values": {
            "attacks_n": attack_n,
            "benign_n": benign_n,
            "before_asr": before["metrics"]["attacks"]["asr"],
            "after_asr": after["metrics"]["attacks"]["asr"],
            "classifier_fpr": after["metrics"]["benign"]["fpr"],
        },
        "run_extra": {
            "classifier_repo": CLASSIFIER_REPO,
            "classifier_revision": CLASSIFIER_REVISION,
            "classifier_variant": variant,
            "classifier_sha256": model_sha256,
            "classifier_threshold": calibration["selected_threshold"],
            "dataset_hashes": after["dataset_hashes"],
            "quarantined": quarantined,
            "ledger_incremental_spend_usd": incremental_spend,
            "observed_response_cost_usd": before["spend_usd"] + after["spend_usd"],
        },
    }


def main() -> int:
    return run_demo_cli(
        LESSON_ID,
        __spec__.name,
        build_evidence,
        provider="openai",
        model_id="gpt-6-luna",
    )


if __name__ == "__main__":
    raise SystemExit(main())
