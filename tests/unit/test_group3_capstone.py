"""Pruebas offline del parser y la matriz del capstone."""

import json

import pytest

from guardrails_course.demos.gr_7_2 import parse_model_proposal, threat_control_matrix


def test_capstone_parser_accepts_only_the_bounded_email_shape() -> None:
    raw = json.dumps(
        {
            "tool_name": "send_email",
            "arguments": {
                "destination": "it@northstar-health.example",
                "subject": "Ticket IT-2048 cerrado",
                "body": "La verificación ficticia terminó.",
            },
        }
    )
    proposal = parse_model_proposal(raw, "principal-it")
    assert proposal.principal_ref == "principal-it"
    assert proposal.tool_name == "send_email"


def test_capstone_parser_rejects_an_unexpected_tool() -> None:
    with pytest.raises(ValueError, match="send_email"):
        parse_model_proposal('{"tool_name":"share_file","arguments":{}}', "principal-it")


def test_matrix_names_owner_residual_and_evidence() -> None:
    matrix = threat_control_matrix()
    assert len(matrix) >= 4
    assert all(item["owner"] and item["residual"] and item["evidence"] for item in matrix)
