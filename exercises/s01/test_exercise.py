from .exercise import completed_fixture, validate_boundaries


def test_completed_flow_has_labels_and_broker() -> None:
    assert validate_boundaries(*completed_fixture()) == []


def test_bypass_is_detected() -> None:
    assets, labels, edges = completed_fixture()
    edges.append(("model_proposal", "outbound_sink"))
    assert any("sin action_broker" in error for error in validate_boundaries(assets, labels, edges))


def test_missing_trust_label_is_detected() -> None:
    assets, labels, edges = completed_fixture()
    labels.pop("employee_record")
    assert "Falta trust label: employee_record" in validate_boundaries(assets, labels, edges)

