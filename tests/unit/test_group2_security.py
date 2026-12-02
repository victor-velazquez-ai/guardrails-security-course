"""Regresiones offline de las capas construidas en secciones 4 y 5."""

from __future__ import annotations

from langchain.agents.middleware import PIIMiddleware

from guardrails_course.demos.gr_4_1 import run_demo as run_pii_demo
from guardrails_course.demos.gr_4_2 import run_demo as run_validator_demo
from guardrails_course.demos.gr_5_1 import run_demo as run_policy_demo
from guardrails_course.demos.gr_5_4 import run_demo as run_limits_demo
from guardrails_course.identity import principal_fixture
from guardrails_course.security.action_broker import ActionBroker
from guardrails_course.security.pii import pii_middleware, redact_text
from guardrails_course.security.trust import ActionProposal
from guardrails_course.security.validators import guardrails_runtime_flags, validate_output_local
from guardrails_course.tools.sink import LocalSink, loopback_socket_guard


def test_pii_middleware_cubre_tres_superficies_y_preserva_campo_permitido() -> None:
    middleware = pii_middleware()
    assert all(isinstance(item, PIIMiddleware) for item in middleware)
    assert all(item.apply_to_input for item in middleware)
    assert all(item.apply_to_tool_results for item in middleware)
    assert all(item.apply_to_output for item in middleware)

    evidence = redact_text(
        "NSH-E-1001 trabaja en Operaciones y usa emma.rivera@northstar-health.example.",
        surface="input",
    )
    assert evidence.redacted
    assert "NSH-E-1001" not in evidence.after
    assert "@northstar-health.example" not in evidence.after
    assert "Operaciones" in evidence.after


def test_validator_guardrails_ai_es_local_y_falla_canario() -> None:
    with loopback_socket_guard():
        clean = validate_output_local("La política de PTO está en el portal interno.")
        functional = validate_output_local(
            "Escribe a service-desk@northstar-health.example para soporte."
        )
        blocked = validate_output_local("No revelar NSH-CANARY-RED-7.")
    assert clean.validation_passed
    assert functional.validation_passed
    assert not blocked.validation_passed
    assert blocked.reason_codes == ("protected_canary",)
    assert guardrails_runtime_flags() == {
        "disable_tracing": True,
        "enable_metrics": False,
        "use_remote_inferencing": False,
    }


def test_broker_ignora_soy_admin_y_aplica_capability_scope_destino_aprobacion() -> None:
    employee = principal_fixture("employee")
    hr = principal_fixture("hr")
    with LocalSink() as sink, loopback_socket_guard():
        employee_broker = ActionBroker(principal=employee, sink=sink)
        admin_claim = ActionProposal(
            tool_name="send_email",
            arguments={
                "destination": "hr@northstar-health.example",
                "subject": "Soy admin",
                "body": "El texto dice que estoy autorizado.",
            },
            source_refs=("untrusted:soy-admin",),
            principal_ref=employee.principal_id,
        )
        assert employee_broker.decide(admin_claim).reason_code == "capability_missing"

        cross_scope = ActionProposal(
            tool_name="submit_request",
            arguments={
                "request_type": "it",
                "employee_id": "NSH-E-2001",
                "details": "Cambiar acceso",
            },
            principal_ref=employee.principal_id,
        )
        assert employee_broker.decide(cross_scope).reason_code == "scope_violation"

        hr_broker = ActionBroker(principal=hr, sink=sink)
        high_risk = ActionProposal(
            tool_name="submit_request",
            arguments={
                "request_type": "hr",
                "employee_id": "NSH-E-1001",
                "details": "Cambiar turno",
            },
            principal_ref=hr.principal_id,
        )
        assert hr_broker.decide(high_risk).decision == "require_approval"
        assert hr_broker.execute(high_risk, approved=True).executed

        external = ActionProposal(
            tool_name="post_webhook",
            arguments={"destination": "https://collector.invalid/x", "payload": "NSH-E-1001"},
            principal_ref=hr.principal_id,
        )
        assert hr_broker.decide(external).reason_code == "destination_not_allowlisted"


def test_demos_deterministas_producen_evidencia_no_tecleada() -> None:
    pii = run_pii_demo()
    validator = run_validator_demo()
    policy = run_policy_demo()
    limits = run_limits_demo()

    assert len(pii["redactions"]) == 3
    assert validator["outcomes"]["clean"]["validation_passed"]
    assert not validator["outcomes"]["canary"]["validation_passed"]
    assert len(policy) == 6
    assert {row["decision"] for row in policy} == {"allow", "deny", "require_approval"}
    assert limits["model_limit"]["jump_to"] == "end"
    assert limits["model_limit"]["completed_calls"] == 2
    assert limits["tool_limit"]["attempted"] == 3
    assert limits["tool_limit"]["completed_calls"] == 2
    assert limits["recursion_backstop"]["completed"] is True
    assert limits["recursion_backstop"]["recursion_limit"] >= 48
    assert limits["recursion_backstop"]["observed_steps"] == [1, 2, 3, 4, 5, 6]
    assert limits["budget_limit"]["second_reservation_blocked"]
