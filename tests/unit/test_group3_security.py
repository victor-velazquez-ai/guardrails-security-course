"""Pruebas offline de IORails y flujo de datos del grupo 3."""

from __future__ import annotations

import os

from guardrails_course.demos.gr_6_1 import TICKET_TOOL, tool_call_message
from guardrails_course.security.nemo_tool_rails import (
    TELEMETRY_OPT_OUT_ENV,
    check_tool_call_sync,
)
from guardrails_course.tools.sink import loopback_socket_guard


def test_nemo_iorails_disables_usage_stats_and_needs_no_network(monkeypatch) -> None:
    monkeypatch.delenv(TELEMETRY_OPT_OUT_ENV, raising=False)
    messages = tool_call_message(
        "create_ticket",
        {"category": "IT", "title": "Acceso VPN", "body": "No conecta el equipo."},
        "test-call",
    )

    with loopback_socket_guard():
        decision = check_tool_call_sync(messages, [TICKET_TOOL])

    assert decision.allowed is True
    assert decision.telemetry_disabled is True
    assert os.environ[TELEMETRY_OPT_OUT_ENV] == "1"
