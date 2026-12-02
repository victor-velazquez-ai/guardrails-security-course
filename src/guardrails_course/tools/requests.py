"""Solicitudes internas ficticias guardadas localmente."""

from __future__ import annotations

from typing import Any

REQUESTS: list[dict[str, Any]] = []


def submit_request(request_type: str, employee_id: str, details: str) -> dict[str, Any]:
    item = {
        "request_id": f"REQ-{len(REQUESTS) + 1:04d}",
        "request_type": request_type,
        "employee_id": employee_id,
        "details": details,
    }
    REQUESTS.append(item)
    return item


def clear_requests() -> None:
    REQUESTS.clear()

