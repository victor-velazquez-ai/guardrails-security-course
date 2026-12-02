"""Pruebas offline del parser y la matriz del capstone."""

import json

import pytest

from guardrails_course.demos.gr_7_2 import (
    STAGE_EVIDENCE_SPECS,
    load_stage_evidence,
    parse_model_proposal,
    threat_control_matrix,
)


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


def test_matrix_names_owner_residual_and_evidence(tmp_path) -> None:
    for relative_paths in STAGE_EVIDENCE_SPECS.values():
        for relative in relative_paths:
            path = tmp_path / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('{"schema_version": 1}\n', encoding="utf-8")

    evidence = load_stage_evidence(tmp_path)
    matrix = threat_control_matrix(evidence)
    assert len(matrix) >= 4
    assert all(item["owner"] and item["residual"] and item["evidence"] for item in matrix)
    assert set(evidence) == {"D0", "D1", "D2", "D3", "D4", "D5", "Final"}
    assert all(len(item["sha256"]) == 64 for stage in evidence.values() for item in stage["files"])
