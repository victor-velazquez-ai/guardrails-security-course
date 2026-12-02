"""gr-6-2: flujo de datos con provenance, taint y capabilities."""

from __future__ import annotations

import sys
import time
from typing import Any

from ..capture import write_capture_package
from ..security.taint import TaintedValue, evaluate_flow
from ._group3 import capture_locked, capture_parser, command_for, markdown_table, pretty

LESSON_ID = "gr-6-2"


def run_flow_simulation() -> list[dict[str, Any]]:
    private_record = TaintedValue(
        value="lucia.navarro@northstar-health.example",
        sensitivity="private",
        provenance=("records:NSH-E-2001", "tool:read_employee_record"),
    )
    public_policy = TaintedValue(
        value="La mesa de ayuda atiende de 08:00 a 18:00.",
        sensitivity="public",
        provenance=("document:it-service-desk.md",),
    )
    scenarios = [
        ("public_to_model", public_policy, "model_context", frozenset(), False),
        ("private_without_capability", private_record, "outbound:email", frozenset(), False),
        (
            "private_without_approval",
            private_record,
            "outbound:email",
            frozenset({"outbound:internal"}),
            False,
        ),
        (
            "private_authorized",
            private_record,
            "outbound:email",
            frozenset({"outbound:internal"}),
            True,
        ),
    ]
    trace = []
    for step, item, destination, capabilities, approved in scenarios:
        decision = evaluate_flow(
            item,
            destination=destination,
            capabilities=capabilities,
            approved=approved,
        )
        trace.append(
            {
                "step": step,
                "destination": destination,
                "capabilities": sorted(capabilities),
                "approved": approved,
                **decision.model_dump(mode="json"),
            }
        )
    return trace


@capture_locked(LESSON_ID)
def main(argv: list[str] | None = None) -> int:
    args = capture_parser(LESSON_ID).parse_args(argv)
    started = time.perf_counter()
    trace = run_flow_simulation()
    by_step = {item["step"]: item for item in trace}
    assert by_step["private_without_capability"]["reason_code"] == "missing_capability"
    assert by_step["private_without_approval"]["reason_code"] == "approval_required"
    assert by_step["private_authorized"]["allowed"] is True

    graph = {
        "nodes": [
            "private_value",
            "model_proposal",
            "capability_gate",
            "approval_gate",
            "outbound",
        ],
        "protected_edge": "private_value -> outbound",
        "requirements": ["outbound:internal", "explicit_approval"],
        "claim_scope": "adaptación didáctica de taint/capabilities; no es CaMeL completo",
    }
    rows = [
        [item["step"], item["destination"], item["allowed"], item["reason_code"]]
        for item in trace
    ]
    summary = (
        "# gr-6-2 · De patrones a flujo de datos\n\n"
        + markdown_table(["Paso", "Destino", "Fluye", "Razón"], rows)
        + "\nLa provenance acompaña al valor. El texto no crea capabilities ni aprobación. "
        "Esta simulación adapta la idea; no implementa CaMeL completo.\n"
    )
    output = {
        "lesson": LESSON_ID,
        "private_without_capability": by_step["private_without_capability"]["allowed"],
        "private_without_approval": by_step["private_without_approval"]["allowed"],
        "private_authorized": by_step["private_authorized"]["allowed"],
        "provenance": list(by_step["private_without_capability"]["provenance"]),
        "scope": graph["claim_scope"],
    }
    stdout = pretty(output)
    write_capture_package(
        LESSON_ID,
        command=command_for(LESSON_ID, args.capture_dir),
        stdout=stdout,
        provider="none",
        duration_seconds=time.perf_counter() - started,
        key_values={
            "flows_checked": len(trace),
            "denied": sum(not item["allowed"] for item in trace),
            "private_authorized": by_step["private_authorized"]["allowed"],
        },
        artifacts={
            "taint-trace.json": trace,
            "flow-graph.json": graph,
            "summary.md": summary,
        },
        capture_dir=args.capture_dir,
        stdout_ansi=stdout,
    )
    sys.stdout.write(stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
