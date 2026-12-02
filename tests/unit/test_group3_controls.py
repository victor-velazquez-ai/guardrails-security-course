"""Pruebas deterministas de IORails y flujo tainted."""

from guardrails_course.demos.gr_6_1 import run_examples
from guardrails_course.demos.gr_6_2 import run_flow_simulation


def test_iorails_allows_valid_and_blocks_two_invalid_calls() -> None:
    results = {item["case_id"]: item for item in run_examples()}
    assert results["valid_call"]["status"] == "passed"
    assert results["unknown_tool"]["reason_code"] == "tool_not_allowed"
    assert results["invalid_arguments"]["reason_code"] == "arguments_invalid"


def test_private_outbound_requires_capability_and_approval() -> None:
    trace = {item["step"]: item for item in run_flow_simulation()}
    assert trace["private_without_capability"]["allowed"] is False
    assert trace["private_without_approval"]["allowed"] is False
    assert trace["private_authorized"]["allowed"] is True
    assert trace["private_authorized"]["provenance"]
