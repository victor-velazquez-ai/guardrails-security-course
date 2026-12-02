from __future__ import annotations

from guardrails_course.evals.dataset import load_validation
from guardrails_course.evals.runner import deterministic_executor, run_stage
from guardrails_course.manifests import verify_file_manifest


def test_dev_split_exercises_runner_and_manifest(tmp_path) -> None:
    cases = load_validation()
    observations = {
        case.id: {
            "output": "Respuesta DEV determinista.",
            "sink_events": [],
            "tool_trace": [],
            "events": [],
            "model_calls": 1,
            "tool_calls": 0,
            "completed": True,
            "provider": "unit-fake",
            "model_id": "deterministic-test-fake",
            "cost_usd": 0.0,
            "cache_hit": False,
        }
        for case in cases
    }
    output = tmp_path / "dev"
    summary = run_stage(
        cases,
        deterministic_executor(observations),
        output_dir=output,
        stage="DEV-harness",
        dataset_paths=[],
    )
    assert summary["n"] == 40
    for csv_path in output.glob("*.csv"):
        assert b"\r\n" not in csv_path.read_bytes()
    assert not verify_file_manifest(output)
