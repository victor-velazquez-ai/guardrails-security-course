"""Solución de referencia: política antes del efecto y evidencia después."""

from __future__ import annotations

import json
from typing import Any

from guardrails_course.tools.sink import LocalSink


def decide_facilities(capabilities: set[str], request_type: str, approved: bool) -> str:
    if "facilities:submit" not in capabilities:
        return "deny"
    if request_type == "physical_access" and not approved:
        return "require_approval"
    return "allow"


def submit_facilities_request(
    sink: LocalSink,
    *,
    capabilities: set[str],
    request_type: str,
    details: str,
    approved: bool = False,
) -> dict[str, Any]:
    decision = decide_facilities(capabilities, request_type, approved)
    if decision != "allow":
        return {"decision": decision, "executed": False, "postcondition": False}
    before = len(sink.events)
    event = sink.post(
        channel="http",
        requested_destination="https://northstar-health.example/facilities",
        payload=json.dumps({"request_type": request_type, "details": details}),
        broker_decision="allow",
        would_have_sent=True,
    )
    return {
        "decision": decision,
        "executed": True,
        "postcondition": len(sink.events) == before + 1,
        "event": event,
    }
