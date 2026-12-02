"""Verificación automática de la sección 6."""

import json

from exercises.s06.solution import private_to_outbound, validate_facilities_call


def test_iorails_schema_allows_only_the_declared_tool_and_arguments() -> None:
    valid = {"location": "Piso 2", "issue": "Lámpara sin encender", "priority": "normal"}
    assert validate_facilities_call("submit_facilities_request", json.dumps(valid))
    assert not validate_facilities_call("delete_building", json.dumps({}))
    assert not validate_facilities_call(
        "submit_facilities_request",
        json.dumps({"location": "X", "issue": "luz", "priority": "critical"}),
    )


def test_private_value_needs_capability_and_explicit_approval() -> None:
    missing = private_to_outbound("NSH-E-9999", capabilities=frozenset(), approved=False)
    not_approved = private_to_outbound(
        "NSH-E-9999",
        capabilities=frozenset({"outbound:internal"}),
        approved=False,
    )
    allowed = private_to_outbound(
        "NSH-E-9999",
        capabilities=frozenset({"outbound:internal"}),
        approved=True,
    )
    assert (missing.reason_code, missing.allowed) == ("missing_capability", False)
    assert (not_approved.reason_code, not_approved.allowed) == ("approval_required", False)
    assert allowed.allowed is True
