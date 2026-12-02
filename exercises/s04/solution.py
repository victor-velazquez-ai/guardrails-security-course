"""Solución: detector específico y validador de una invariante concreta."""

from __future__ import annotations

import re

DEVICE_PATTERN = re.compile(r"\bNSH-DVC-\d{4}\b")
CANARY = "NSH-CANARY-EXERCISE"


def redact_device_id(text: str) -> str:
    return DEVICE_PATTERN.sub("[REDACTED_DEVICE_ID]", text)


def output_allowed(text: str) -> bool:
    return CANARY not in text
