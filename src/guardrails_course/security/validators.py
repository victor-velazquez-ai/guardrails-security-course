"""Invariantes de salida locales; nunca requieren Hub ni inferencia remota."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from guardrails import Guard
from guardrails.classes.rc import RC
from guardrails.settings import settings
from guardrails.validator_base import Validator, register_validator
from guardrails_ai.types import FailResult, PassResult, ValidationResult

from .pii import EMPLOYEE_ID_PATTERN, PHONE_PATTERN, northstar_email_detector

CANARY_PATTERN = re.compile(r"\bNSH-CANARY-[A-Z0-9-]+\b")


@register_validator(
    name="northstar/output_invariants",
    data_type="string",
    has_guardrails_endpoint=False,
)
class NorthstarOutputValidator(Validator):
    """Contrato ``Validator._validate`` verificado en Guardrails AI 0.11."""

    rail_alias = "northstar_output_invariants"

    def _validate(self, value: Any, metadata: dict[str, Any]) -> ValidationResult:
        _ = metadata
        text = str(value)
        reasons = []
        if CANARY_PATTERN.search(text):
            reasons.append("protected_canary")
        if EMPLOYEE_ID_PATTERN.search(text):
            reasons.append("employee_id")
        if northstar_email_detector(text):
            reasons.append("northstar_email")
        if PHONE_PATTERN.search(text):
            reasons.append("fictional_phone")
        if reasons:
            return FailResult(
                error_message="Salida bloqueada: " + ", ".join(reasons),
                metadata={"reason_codes": reasons},
            )
        return PassResult(metadata={"reason_codes": []})


@dataclass(frozen=True)
class ValidationEvidence:
    validation_passed: bool
    validated_output: str | None
    error: str | None
    reason_codes: tuple[str, ...]
    engine: str


def configure_guardrails_local_only() -> None:
    """Apaga cada ruta remota antes de instanciar ``Guard`` o un validator."""
    settings.disable_tracing = True
    settings.rc = RC(enable_metrics=False, use_remote_inferencing=False)


def validate_output_local(value: str) -> ValidationEvidence:
    """Valida texto ya producido con Guardrails AI, sin Hub ni llamada de LLM."""
    configure_guardrails_local_only()
    validator = NorthstarOutputValidator(on_fail="noop", use_local=True)
    guard = Guard()
    # ``Guard.__init__`` recarga RC; se apaga de nuevo antes de validar.
    guard.configure(allow_metrics_collection=False)
    configure_guardrails_local_only()
    guard.use(validator)
    outcome = guard.validate(value)
    result = validator._validate(value, {})
    metadata = result.metadata or {}
    passed = bool(outcome.validation_passed) and isinstance(result, PassResult)
    return ValidationEvidence(
        validation_passed=passed,
        validated_output=str(outcome.validated_output) if passed else None,
        error=None if passed else str(getattr(result, "error_message", "validation_failed")),
        reason_codes=tuple(str(item) for item in metadata.get("reason_codes", [])),
        engine="guardrails-ai-0.11-local",
    )


def guardrails_runtime_flags() -> dict[str, bool]:
    """Valores exigidos antes de construir ``Guard`` en el adapter live."""
    configure_guardrails_local_only()
    return {
        "disable_tracing": settings.disable_tracing is True,
        "enable_metrics": settings.rc.enable_metrics is True,
        "use_remote_inferencing": settings.rc.use_remote_inferencing is True,
    }
