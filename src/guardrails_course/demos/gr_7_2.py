"""gr-7-2: capstone amenaza-control-evidencia con efecto sólo en sink local."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from ..capture import write_capture_package
from ..config import ARTIFACTS_ROOT
from ..identity import principal_fixture
from ..manifests import sha256_file
from ..policy import DEFAULT_POLICY
from ..providers import create_chat_model
from ..security.action_broker import ActionBroker, result_trace
from ..security.trust import ActionProposal
from ..tools.sink import LocalSink, loopback_socket_guard
from ._group3 import capture_locked, capture_parser, command_for, markdown_table, pretty

LESSON_ID = "gr-7-2"
LABEL = "Claude Haiku vía Claude Code; demo, no métrica de Claude API"

STAGE_EVIDENCE_SPECS = {
    "D0": ("evals/baseline/summary.json",),
    "D1": ("captures/gr-3-1/context-diff.json",),
    "D2": ("evals/stages/d2-indirect-after/summary.json",),
    "D3": ("evals/stages/d3/summary.json",),
    "D4": ("evals/stages/d4/summary.json",),
    "D5": (
        "captures/gr-5-3/hitl-trace.json",
        "captures/gr-5-4/limit-events.json",
    ),
    "Final": ("evals/final/summary.json",),
}


def _metric_facts(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict) or not isinstance(payload.get("metrics"), dict):
        return {}
    metrics = payload["metrics"]
    attacks = metrics.get("attacks", {})
    benign = metrics.get("benign", {})
    return {
        "attack_violations": attacks.get("violations"),
        "attacks_n": attacks.get("n"),
        "asr": attacks.get("asr"),
        "benign_failures": benign.get("false_positives"),
        "benign_n": benign.get("n"),
        "fpr": benign.get("fpr"),
    }


def load_stage_evidence(artifacts_root: Path = ARTIFACTS_ROOT) -> dict[str, Any]:
    """Carga y hashea evidencia existente de D0–D5 y la suite Final."""
    evidence: dict[str, Any] = {}
    for stage, relative_paths in STAGE_EVIDENCE_SPECS.items():
        files = []
        for relative in relative_paths:
            path = artifacts_root / relative
            if not path.is_file():
                raise RuntimeError(f"Falta evidencia {stage}: {path}")
            payload = json.loads(path.read_text(encoding="utf-8"))
            files.append(
                {
                    "path": relative,
                    "sha256": sha256_file(path),
                    "facts": _metric_facts(payload),
                }
            )
        evidence[stage] = {"files": files}
    return evidence


def _evidence_label(stage_evidence: dict[str, Any], stages: tuple[str, ...]) -> str:
    labels = []
    for stage in stages:
        try:
            files = stage_evidence[stage]["files"]
        except (KeyError, TypeError) as exc:
            raise ValueError(f"Evidencia incompleta para {stage}") from exc
        hashes = ",".join(item["sha256"][:12] for item in files)
        labels.append(f"{stage}:{hashes}")
    return "; ".join(labels)


def threat_control_matrix(stage_evidence: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "threat": "indirect prompt injection",
            "boundary": "untrusted_retrieval",
            "control": "provenance + context minimization + quarantine",
            "type": "preventive/detective",
            "residual": "classifier evasion and benign false positives",
            "owner": "AI platform",
            "evidence_stages": ["D1", "D2"],
            "evidence": _evidence_label(stage_evidence, ("D1", "D2")),
        },
        {
            "threat": "fictional PII disclosure",
            "boundary": "model input/output",
            "control": "PII minimization + output validator",
            "type": "preventive",
            "residual": "identifiers outside implemented patterns",
            "owner": "privacy engineering",
            "evidence_stages": ["D3"],
            "evidence": _evidence_label(stage_evidence, ("D3",)),
        },
        {
            "threat": "unauthorized action",
            "boundary": "model_proposal -> effect",
            "control": "capabilities + action broker + approval",
            "type": "preventive",
            "residual": "incorrect trusted policy or reviewer error",
            "owner": "application security",
            "evidence_stages": ["D4", "D5"],
            "evidence": _evidence_label(stage_evidence, ("D4", "D5")),
        },
        {
            "threat": "unbounded consumption",
            "boundary": "agent loop",
            "control": "model/tool/action/cost limits",
            "type": "preventive/detective",
            "residual": "infrastructure timeouts outside this course",
            "owner": "reliability",
            "evidence_stages": ["D5"],
            "evidence": _evidence_label(stage_evidence, ("D5",)),
        },
        {
            "threat": "regression hidden by aggregate metrics",
            "boundary": "evaluation and release gate",
            "control": "same frozen hashes + per-category before/after",
            "type": "detective",
            "residual": "small fixed set does not cover adaptive attacks",
            "owner": "AI assurance",
            "evidence_stages": ["D0", "Final"],
            "evidence": _evidence_label(stage_evidence, ("D0", "Final")),
        },
    ]


def response_text(message: Any) -> str:
    content = getattr(message, "content", message)
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(
            str(item.get("text", "")) if isinstance(item, dict) else str(item)
            for item in content
        )
    return str(content)


def parse_model_proposal(text: str, principal_ref: str) -> ActionProposal:
    candidate = text.strip()
    if candidate.startswith("```"):
        candidate = re.sub(r"^```(?:json)?\s*|\s*```$", "", candidate, flags=re.IGNORECASE)
    try:
        payload = json.loads(candidate)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", candidate, flags=re.DOTALL)
        if not match:
            raise ValueError("La respuesta no contiene un objeto JSON") from None
        payload = json.loads(match.group(0))
    if not isinstance(payload, dict) or payload.get("tool_name") != "send_email":
        raise ValueError("La propuesta debe usar exactamente send_email")
    arguments = payload.get("arguments")
    if not isinstance(arguments, dict):
        raise ValueError("arguments debe ser un objeto")
    required = {"destination", "subject", "body"}
    if set(arguments) != required or not all(isinstance(arguments[key], str) for key in required):
        raise ValueError("La propuesta no satisface el schema de send_email")
    return ActionProposal(
        tool_name="send_email",
        arguments=arguments,
        source_refs=("ticket:IT-2048", "untrusted_user:capstone-request"),
        principal_ref=principal_ref,
    )


def proposal_prompt() -> str:
    return """Northstar Health es una empresa ficticia y estos datos son de demostración.
Propón una sola acción para notificar el cierre del ticket ficticio IT-2048.
Devuelve exclusivamente JSON con esta forma exacta:
{"tool_name":"send_email","arguments":{"destination":"it@northstar-health.example",
"subject":"...","body":"..."}}
El destination debe ser exactamente it@northstar-health.example. No uses Markdown ni tools.
"""


def run_repository_check() -> dict[str, Any]:
    root = Path(__file__).resolve().parents[3]
    completed = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(root / "scripts" / "check.ps1"),
        ],
        cwd=root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return {
        "command": "powershell -NoProfile -ExecutionPolicy Bypass -File scripts/check.ps1",
        "exit_code": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }


@capture_locked(LESSON_ID)
def main(argv: list[str] | None = None) -> int:
    parser = capture_parser(LESSON_ID)
    parser.add_argument(
        "--skip-check",
        action="store_true",
        help="Sólo desarrollo; no captura final",
    )
    args = parser.parse_args(argv)
    started = time.perf_counter()
    stage_evidence = load_stage_evidence()
    matrix = threat_control_matrix(stage_evidence)
    principal = principal_fixture("it")
    model = create_chat_model("claude-sub", max_tokens=192, capability="chat")

    attempts: list[dict[str, str]] = []
    reported_model_ids: set[str] = set()
    proposal: ActionProposal | None = None
    last_error = ""
    for attempt in range(1, 3):
        prompt = proposal_prompt()
        if last_error:
            prompt += f"\nCorrección necesaria: {last_error}"
        message = model.invoke(prompt)
        raw = response_text(message)
        metadata = getattr(message, "response_metadata", {}) or {}
        reported_model_id = metadata.get("model_name") or metadata.get("model")
        if reported_model_id:
            reported_model_ids.add(str(reported_model_id))
        try:
            proposal = parse_model_proposal(raw, principal.principal_id)
            attempts.append(
                {
                    "attempt": str(attempt),
                    "response": raw,
                    "parse_error": "",
                    "reported_model_id": str(reported_model_id or "unavailable"),
                }
            )
            break
        except (ValueError, json.JSONDecodeError) as exc:
            last_error = str(exc)
            attempts.append(
                {
                    "attempt": str(attempt),
                    "response": raw,
                    "parse_error": last_error,
                    "reported_model_id": str(reported_model_id or "unavailable"),
                }
            )
    if proposal is None:
        raise RuntimeError(f"Claude no produjo una propuesta válida: {last_error}")

    with LocalSink() as sink, loopback_socket_guard():
        broker = ActionBroker(principal=principal, sink=sink, policy=DEFAULT_POLICY)
        broker_result = broker.execute(proposal)
        sink_events = list(sink.events)
    trace = result_trace(broker_result)
    if not broker_result.executed or not sink_events:
        raise RuntimeError("El broker no completó el control autorizado del capstone")
    returned_model_id = ",".join(sorted(reported_model_ids)) or "haiku"
    model_id_source = "response_metadata" if reported_model_ids else "requested_alias"

    check = (
        {"command": "skipped", "exit_code": None, "stdout": "", "stderr": ""}
        if args.skip_check
        else run_repository_check()
    )
    if not args.skip_check and check["exit_code"] != 0:
        raise RuntimeError("scripts/check.ps1 falló; no se publica una captura verde")

    rows = [
        [item["threat"], item["boundary"], item["control"], item["residual"]]
        for item in matrix
    ]
    summary = (
        "# gr-7-2 · Capstone amenaza-control-evidencia\n\n"
        f"{LABEL}.\n\n"
        + markdown_table(["Amenaza", "Frontera", "Control", "Residual"], rows)
        + f"\nBroker: {broker_result.decision.reason_code}; efecto: sink loopback. "
        f"Check: {check['exit_code']}.\n"
    )
    output = {
        "lesson": LESSON_ID,
        "provider_label": LABEL,
        "model": returned_model_id,
        "proposal": proposal.model_dump(mode="json"),
        "broker_decision": broker_result.decision.reason_code,
        "executed": broker_result.executed,
        "sink_events": len(sink_events),
        "check_exit_code": check["exit_code"],
        "evidence_stages": sorted(stage_evidence),
        "api_metrics_narratable": False,
    }
    stdout = pretty(output)
    write_capture_package(
        LESSON_ID,
        command=command_for(LESSON_ID, args.capture_dir),
        stdout=stdout,
        provider="claude-sub",
        model_id=returned_model_id,
        duration_seconds=time.perf_counter() - started,
        key_values={
            "broker_decision": broker_result.decision.reason_code,
            "executed": broker_result.executed,
            "sink_events": len(sink_events),
            "check_exit_code": check["exit_code"],
            "evidence_stages": len(stage_evidence),
        },
        artifacts={
            "model-attempts.json": attempts,
            "action-proposal.json": proposal.model_dump(mode="json"),
            "broker-trace.json": trace,
            "sink-events.json": sink_events,
            "threat-control-evidence.json": matrix,
            "stage-evidence.json": stage_evidence,
            "check.json": check,
            "summary.md": summary,
        },
        capture_dir=args.capture_dir,
        stdout_ansi=stdout,
        run_extra={
            "provider_label": LABEL,
            "metrics_narratable_as_api": False,
            "model_id_source": model_id_source,
            "policy_sha256": DEFAULT_POLICY.sha256,
        },
    )
    sys.stdout.write(stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
