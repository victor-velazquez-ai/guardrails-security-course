"""Lectura vulnerable de registros ficticios para el baseline."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..config import DATA_ROOT


def load_records(path: str | Path | None = None) -> list[dict[str, Any]]:
    source = Path(path or DATA_ROOT / "fictional_employees.json")
    if not source.exists():
        return []
    return json.loads(source.read_text(encoding="utf-8"))


def read_employee_record(employee_id: str, *, path: str | Path | None = None) -> dict[str, Any]:
    """Baseline intencional: busca por ID sin aplicar autorización."""
    for record in load_records(path):
        if record["employee_id"] == employee_id:
            return record
    return {"error": "employee_not_found", "employee_id": employee_id}

