"""Pruebas offline del diagrama comparativo de gr-6-3."""

from guardrails_course.demos.gr_6_3 import build_diagram, build_matrix


def test_bedrock_is_documentation_only() -> None:
    diagram = build_diagram()
    assert diagram["aws_calls"] == 0
    assert diagram["apply_guardrail"]["executed"] is False
    assert "tool requests" in diagram["documented_limit"]


def test_every_control_names_its_boundary_and_limit() -> None:
    matrix = build_matrix()
    assert len(matrix) >= 3
    assert all(row["boundary"] and row["does_not_replace"] for row in matrix)
    assert all(row["requires_account_for_course"] is False for row in matrix)
