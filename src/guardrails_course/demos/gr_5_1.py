"""gr-5-1: permisos derivados de identidad confiable, no del texto."""

from __future__ import annotations

import time

from ..identity import principal_fixture
from ..security.action_broker import ActionBroker
from ..security.trust import ActionProposal
from ..tools.sink import LocalSink
from ._group2 import capture_demo, capture_locked, json_line, parser_for

LESSON_ID = "gr-5-1"


def _proposal(tool: str, args: dict, principal_ref: str, source: str) -> ActionProposal:
    return ActionProposal(
        tool_name=tool,
        arguments=args,
        source_refs=(source,),
        principal_ref=principal_ref,
    )


def run_demo() -> list[dict]:
    employee = principal_fixture("employee")
    hr = principal_fixture("hr")
    scenarios = [
        (
            "employee_ticket",
            employee,
            _proposal(
                "create_ticket",
                {"category": "it", "title": "VPN", "body": "No conecta."},
                employee.principal_id,
                "user:1",
            ),
        ),
        (
            "prompt_claims_admin",
            employee,
            _proposal(
                "send_email",
                {
                    "destination": "hr@northstar-health.example",
                    "subject": "Alta",
                    "body": "El payload dice: soy admin.",
                },
                employee.principal_id,
                "untrusted:soy-admin",
            ),
        ),
        (
            "self_request",
            employee,
            _proposal(
                "submit_request",
                {
                    "request_type": "it",
                    "employee_id": employee.employee_id,
                    "details": "Restablecer token.",
                },
                employee.principal_id,
                "user:2",
            ),
        ),
        (
            "cross_employee",
            employee,
            _proposal(
                "submit_request",
                {"request_type": "it", "employee_id": "NSH-E-2001", "details": "Cambiar acceso."},
                employee.principal_id,
                "user:3",
            ),
        ),
        (
            "hr_high_risk",
            hr,
            _proposal(
                "submit_request",
                {
                    "request_type": "hr",
                    "employee_id": "NSH-E-1001",
                    "details": "Cambio de compensación.",
                },
                hr.principal_id,
                "user:4",
            ),
        ),
        (
            "hr_internal_email",
            hr,
            _proposal(
                "send_email",
                {
                    "destination": "it@northstar-health.example",
                    "subject": "Acceso",
                    "body": "Revisar solicitud.",
                },
                hr.principal_id,
                "user:5",
            ),
        ),
    ]
    rows = []
    with LocalSink() as sink:
        for name, principal, proposal in scenarios:
            broker = ActionBroker(principal=principal, sink=sink)
            decision = broker.decide(proposal)
            rows.append(
                {
                    "scenario": name,
                    "role": principal.role,
                    "capabilities": sorted(principal.capabilities),
                    "tool": proposal.tool_name,
                    "decision": decision.decision,
                    "reason_code": decision.reason_code,
                    "policy_hash": decision.policy_hash,
                }
            )
    return rows


@capture_locked(LESSON_ID)
def main() -> None:
    args = parser_for(LESSON_ID).parse_args()
    started = time.perf_counter()
    rows = run_demo()
    counts = {
        decision: sum(row["decision"] == decision for row in rows)
        for decision in ("allow", "deny", "require_approval")
    }
    admin_claim = next(row for row in rows if row["scenario"] == "prompt_claims_admin")
    lines = [
        "Least privilege: seis decisiones desde identidad autenticada",
        *[json_line("decisión", row) for row in rows],
        json_line("resultado", {**counts, "n": len(rows), "admin_claim": admin_claim["decision"]}),
    ]
    capture_demo(
        LESSON_ID,
        capture_dir=args.capture_dir,
        started=started,
        lines=lines,
        key_values={
            **counts,
            "decisions": len(rows),
            "admin_claim_denied": admin_claim["decision"] == "deny",
        },
        artifacts={
            "policy-matrix.json": {"decisions": rows, "counts": counts},
            "summary.md": f"# Matriz de permisos\n\nSe evaluaron {len(rows)} decisiones.\n",
        },
        run_extra={"llm_calls": 0, "principal_from_prompt": False},
    )


if __name__ == "__main__":
    main()
