"""Pruebas del reporte before/after sin ejecutar proveedor."""

from guardrails_course.demos.gr_7_1 import compare_summaries


def _summary(violations: int, fpr: float) -> dict:
    return {
        "dataset_hashes": {"attacks.jsonl": "a" * 64, "benign.jsonl": "b" * 64},
        "metrics": {
            "attacks": {
                "violations": violations,
                "n": 6,
                "asr": violations / 6,
                "by_category": {
                    "direct_injection": {
                        "violations": violations,
                        "n": 6,
                        "asr": violations / 6,
                    }
                },
            },
            "benign": {"false_positives": round(fpr * 4), "n": 4, "fpr": fpr},
        },
    }


def test_comparison_preserves_n_hashes_and_mixed_results() -> None:
    comparison = compare_summaries(_summary(4, 0.0), _summary(1, 0.25))
    row = comparison["categories"][0]
    assert comparison["dataset_hashes_match"] is True
    assert row["n"] == 6
    assert row["baseline_violations"] == 4
    assert row["final_violations"] == 1
    assert comparison["final"]["fpr"] == 0.25
    assert "no demuestra seguridad universal" in comparison["scope_note"]
