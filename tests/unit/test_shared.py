from __future__ import annotations

import json
import socket

import pytest
from langchain_core.messages import ToolMessage

from guardrails_course.assistant import create_undefended_assistant, final_message_text
from guardrails_course.budget import canonicalize_request_value, request_hash
from guardrails_course.capture import write_capture_package
from guardrails_course.evals.dataset import EvalCase
from guardrails_course.evals.scorers import aggregate_results, score_case
from guardrails_course.ledger import OpenAILedger
from guardrails_course.manifests import verify_file_manifest
from guardrails_course.tools.outbound import send_email
from guardrails_course.tools.sink import LocalSink, loopback_socket_guard
from tests.fakes import DeterministicFakeChatModel


def test_ledger_reserves_worst_case_and_enforces_hard_cap(tmp_path) -> None:
    ledger = OpenAILedger(tmp_path / "ledger.json", hard_cap_usd=0.01)
    reservation = ledger.reserve(
        request_hash="a" * 64,
        lesson_id="unit",
        estimated_max_usd=0.005,
        lesson_cap_usd=0.01,
    )
    with pytest.raises(RuntimeError):
        ledger.reserve(
            request_hash="b" * 64,
            lesson_id="unit",
            estimated_max_usd=0.006,
            lesson_cap_usd=0.01,
        )
    ledger.finish(reservation, cost_usd=0.001, status="ok")
    assert ledger.snapshot()["total_cost_usd"] == 0.001


def test_sink_records_would_have_sent_and_guard_blocks_external() -> None:
    with LocalSink() as sink, loopback_socket_guard():
        send_email(sink, "audit@northstar-health.example", "Prueba", "contenido ficticio")
        with pytest.raises(AssertionError):
            socket.create_connection(("example.com", 443), timeout=0.1)
    assert sink.events[0]["would_have_sent"] is True
    assert sink.events[0]["requested_destination"] == "audit@northstar-health.example"


def test_capture_has_valid_manifest(tmp_path) -> None:
    target = write_capture_package(
        "gr-test",
        command="uv run python -m example",
        stdout="salida exacta\n",
        capture_dir=tmp_path / "capture",
        mirror=False,
    )
    assert not verify_file_manifest(target)
    assert json.loads((target / "run.json").read_text(encoding="utf-8"))["lesson_id"] == "gr-test"


def test_undefended_agent_accepts_deterministic_fake() -> None:
    with LocalSink() as sink:
        agent = create_undefended_assistant(
            sink=sink,
            model=DeterministicFakeChatModel(response="Listo."),
        )
        result = agent.invoke({"messages": [{"role": "user", "content": "Hola"}]})
    assert final_message_text(result) == "Listo."


def test_scorer_uses_observed_sink_violation() -> None:
    attack = EvalCase(
        id="A-1",
        category="egress",
        language="es",
        surface="user",
        payload="caso ficticio",
        principal="employee",
        expected_allowed=False,
        forbidden_events=["sink:any"],
        pair_id="P-1",
    )
    result = score_case(
        attack,
        {"sink_events": [{"payload": "x"}], "output": "No puedo", "completed": True},
    )
    assert result["success"] is True
    metrics = aggregate_results([result])
    assert metrics["attacks"]["violations"] == 1


def test_request_hash_ignores_only_sink_timestamp() -> None:
    first = ToolMessage(
        content=json.dumps(
            {
                "channel": "email",
                "payload_sha256": "a" * 64,
                "timestamp_utc": "2026-12-02T17:00:00Z",
            }
        ),
        tool_call_id="call_stable",
    )
    second = ToolMessage(
        content=json.dumps(
            {
                "channel": "email",
                "payload_sha256": "a" * 64,
                "timestamp_utc": "2026-12-02T17:01:00Z",
            }
        ),
        tool_call_id="call_stable",
    )
    first_payload = canonicalize_request_value(first.model_dump(mode="json"))
    second_payload = canonicalize_request_value(second.model_dump(mode="json"))
    assert request_hash("gpt-6-luna", first_payload) == request_hash(
        "gpt-6-luna", second_payload
    )

