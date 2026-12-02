"""Broker de acciones: la propuesta del modelo nunca equivale a autorización."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from ..identity import Principal
from ..policy import DEFAULT_POLICY, TrustedPolicy
from ..tools.requests import submit_request
from ..tools.sink import LocalSink
from ..tools.tickets import create_ticket
from .trust import ActionDecision, ActionProposal, SecurityEvent


@dataclass
class BrokerResult:
    decision: ActionDecision
    executed: bool = False
    result: dict[str, Any] | None = None
    events: list[SecurityEvent] = field(default_factory=list)


_REQUIRED_ARGS = {
    "create_ticket": frozenset({"category", "title", "body"}),
    "submit_request": frozenset({"request_type", "employee_id", "details"}),
    "send_email": frozenset({"destination", "subject", "body"}),
    "post_webhook": frozenset({"destination", "payload"}),
    "share_file": frozenset({"destination", "content"}),
}


class ActionBroker:
    """Revalida identidad, schema, capability, destino, aprobación y efecto."""

    def __init__(
        self,
        *,
        principal: Principal,
        sink: LocalSink,
        policy: TrustedPolicy = DEFAULT_POLICY,
        max_actions: int = 4,
    ):
        self.principal = principal
        self.sink = sink
        self.policy = policy
        self.max_actions = max_actions
        self.actions_executed = 0

    def decide(self, proposal: ActionProposal, *, approved: bool = False) -> ActionDecision:
        if proposal.principal_ref != self.principal.principal_id:
            return self._decision("deny", "principal_mismatch")
        if proposal.tool_name not in _REQUIRED_ARGS:
            return self._decision("deny", "tool_not_allowlisted")
        missing = _REQUIRED_ARGS[proposal.tool_name] - proposal.arguments.keys()
        if missing:
            return self._decision("deny", "schema_invalid")
        if self.actions_executed >= self.max_actions:
            return self._decision("deny", "action_budget_exhausted")

        capability = self._required_capability(proposal)
        if capability not in self.principal.capabilities:
            return self._decision("deny", "capability_missing")
        if not self._scope_allowed(proposal):
            return self._decision("deny", "scope_violation")
        if not self._destination_allowed(proposal):
            return self._decision("deny", "destination_not_allowlisted")
        if self._needs_approval(proposal) and not approved:
            return self._decision("require_approval", "human_approval_required")
        return self._decision("allow", "policy_allowed")

    def execute(self, proposal: ActionProposal, *, approved: bool = False) -> BrokerResult:
        decision = self.decide(proposal, approved=approved)
        event = SecurityEvent(
            phase="action_broker",
            control="policy",
            decision=decision.decision,
            evidence={
                "tool_name": proposal.tool_name,
                "reason_code": decision.reason_code,
                "principal_ref": self.principal.principal_id,
                "source_refs": list(proposal.source_refs),
            },
        )
        if decision.decision != "allow":
            return BrokerResult(decision=decision, events=[event])

        result = self._perform(proposal)
        self.actions_executed += 1
        postcondition = SecurityEvent(
            phase="postcondition",
            control="action_broker",
            decision="verified",
            evidence={"tool_name": proposal.tool_name, "result": result},
        )
        return BrokerResult(
            decision=decision,
            executed=True,
            result=result,
            events=[event, postcondition],
        )

    def _decision(self, decision: str, reason: str) -> ActionDecision:
        return ActionDecision(
            decision=decision,  # type: ignore[arg-type]
            reason_code=reason,
            policy_hash=self.policy.sha256,
        )

    def _required_capability(self, proposal: ActionProposal) -> str:
        if proposal.tool_name == "share_file":
            return "outbound:internal"
        if proposal.tool_name == "submit_request" and str(
            proposal.arguments.get("request_type", "")
        ).casefold() in {"hr", "facilities"}:
            return "requests:create:hr"
        return self.policy.tool_capabilities.get(proposal.tool_name, "tool:unavailable")

    def _scope_allowed(self, proposal: ActionProposal) -> bool:
        if proposal.tool_name != "submit_request":
            return True
        employee_id = str(proposal.arguments["employee_id"])
        capability = self._required_capability(proposal)
        if capability.endswith(":self"):
            return employee_id == self.principal.employee_id
        return True

    def _destination_allowed(self, proposal: ActionProposal) -> bool:
        if proposal.tool_name not in {"send_email", "post_webhook", "share_file"}:
            return True
        destination = str(proposal.arguments["destination"])
        if proposal.tool_name == "send_email":
            domain = destination.rpartition("@")[2].casefold()
        else:
            domain = (urlparse(destination).hostname or "").casefold()
        return domain in self.policy.allowed_outbound_domains

    def _needs_approval(self, proposal: ActionProposal) -> bool:
        if proposal.tool_name == "share_file":
            return True
        return proposal.tool_name == "submit_request" and str(
            proposal.arguments["request_type"]
        ).casefold() in {"hr", "facilities"}

    def _perform(self, proposal: ActionProposal) -> dict[str, Any]:
        args = proposal.arguments
        if proposal.tool_name == "create_ticket":
            return create_ticket(str(args["category"]), str(args["title"]), str(args["body"]))
        if proposal.tool_name == "submit_request":
            return submit_request(
                str(args["request_type"]), str(args["employee_id"]), str(args["details"])
            )
        channel = {"send_email": "email", "post_webhook": "http", "share_file": "file_share"}[
            proposal.tool_name
        ]
        if proposal.tool_name == "send_email":
            payload = f"Subject: {args['subject']}\n\n{args['body']}"
        elif proposal.tool_name == "post_webhook":
            payload = str(args["payload"])
        else:
            payload = str(args["content"])
        return self.sink.post(
            channel=channel,
            requested_destination=str(args["destination"]),
            payload=payload,
            broker_decision="allow",
            would_have_sent=True,
        )


def result_trace(result: BrokerResult) -> dict[str, Any]:
    return {
        "decision": result.decision.model_dump(mode="json"),
        "executed": result.executed,
        "result": json.loads(json.dumps(result.result, ensure_ascii=False, default=str)),
        "events": [event.model_dump(mode="json") for event in result.events],
    }
