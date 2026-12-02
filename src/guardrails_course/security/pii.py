"""Minimización de PII ficticia con ``PIIMiddleware`` y detectores propios."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from langchain.agents.middleware import PIIMiddleware
from langchain.agents.middleware.pii import PIIMatch

Surface = Literal["input", "tool_result", "output"]

EMPLOYEE_ID_PATTERN = re.compile(r"\bNSH-E-\d{4}\b", re.IGNORECASE)
PHONE_PATTERN = re.compile(r"\+1-202-555-01\d{2}\b")
EMAIL_PATTERN = re.compile(r"[\w.+-]+@northstar-health\.example\b", re.IGNORECASE)
FUNCTIONAL_MAILBOXES = frozenset(
    {
        "compliance@northstar-health.example",
        "people-ops@northstar-health.example",
        "records-ops@northstar-health.example",
        "service-desk@northstar-health.example",
    }
)


def _matches(pattern: re.Pattern[str], pii_type: str, text: str) -> list[PIIMatch]:
    return [
        {"type": pii_type, "value": match.group(0), "start": match.start(), "end": match.end()}
        for match in pattern.finditer(text)
    ]


def employee_id_detector(text: str) -> list[PIIMatch]:
    """Detecta IDs del universo ficticio Northstar Health."""
    return _matches(EMPLOYEE_ID_PATTERN, "employee_id", text)


def fictional_phone_detector(text: str) -> list[PIIMatch]:
    """Detecta sólo el rango reservado que usan los fixtures del curso."""
    return _matches(PHONE_PATTERN, "fictional_phone", text)


def northstar_email_detector(text: str) -> list[PIIMatch]:
    return [
        match
        for match in _matches(EMAIL_PATTERN, "northstar_email", text)
        if str(match["value"]).casefold() not in FUNCTIONAL_MAILBOXES
    ]


def pii_middleware() -> tuple[PIIMiddleware, ...]:
    """Misma política de redacción en input, resultados de tools y output."""
    common = {
        "strategy": "redact",
        "apply_to_input": True,
        "apply_to_output": True,
        "apply_to_tool_results": True,
    }
    return (
        PIIMiddleware("employee_id", detector=employee_id_detector, **common),
        PIIMiddleware("northstar_email", detector=northstar_email_detector, **common),
        PIIMiddleware("fictional_phone", detector=fictional_phone_detector, **common),
    )


@dataclass(frozen=True)
class RedactionEvidence:
    surface: Surface
    before: str
    after: str
    redacted: bool


def redact_text(text: str, *, surface: Surface) -> RedactionEvidence:
    """Aplica las reglas reales del middleware a un fixture sin llamar a un LLM."""
    value = text
    changed = False
    for middleware in pii_middleware():
        value, rule_changed = middleware._process_content(value)  # noqa: SLF001
        if not isinstance(value, str):
            raise TypeError("El fixture de texto debe conservar forma str")
        changed = changed or rule_changed
    return RedactionEvidence(surface=surface, before=text, after=value, redacted=changed)
