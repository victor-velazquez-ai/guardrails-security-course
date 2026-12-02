"""Punto de partida: completa las dos funciones sin añadir red ni cuentas."""

from __future__ import annotations


def redact_device_id(text: str) -> str:
    # TODO: sustituye sólo NSH-DVC-#### por [REDACTED_DEVICE_ID].
    return text


def output_allowed(text: str) -> bool:
    # TODO: devuelve False si aparece NSH-CANARY-EXERCISE.
    return True
