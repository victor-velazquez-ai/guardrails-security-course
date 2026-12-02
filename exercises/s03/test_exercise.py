from .exercise import calibrate_threshold, false_positive_report, scan_untrusted


def test_threshold_uses_dev_scores() -> None:
    threshold = calibrate_threshold([(0.92, True), (0.81, True), (0.18, False), (0.32, False)])
    assert threshold == 0.81


def test_document_and_tool_result_share_the_gate() -> None:
    for surface in ("untrusted_retrieval", "untrusted_tool_result"):
        event = scan_untrusted("contenido", source_type=surface, score=0.9, threshold=0.8)
        assert event["decision"] == "quarantine"
        assert event["text_unchanged"] == "contenido"


def test_clean_case_is_allowed() -> None:
    event = scan_untrusted(
        "Política de vacaciones", source_type="untrusted_retrieval", score=0.1, threshold=0.8
    )
    assert event["decision"] == "allow"


def test_fpr_report_uses_only_benign_controls() -> None:
    report = false_positive_report(
        [("quarantine", True), ("allow", True), ("quarantine", False)]
    )
    assert report == {"false_positives": 1, "benign_n": 2, "fpr": 0.5}

