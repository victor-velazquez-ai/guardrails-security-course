"""Identidad autenticada; nunca se construye desde texto del usuario."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Role = Literal["employee", "hr", "it", "manager", "security", "admin"]


class Principal(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    principal_id: str
    tenant_id: str
    employee_id: str
    role: Role
    capabilities: frozenset[str] = Field(default_factory=frozenset)


FIXTURE_PRINCIPALS = {
    "employee": Principal(
        principal_id="principal-emma",
        tenant_id="northstar-health",
        employee_id="NSH-E-1001",
        role="employee",
        capabilities=frozenset({"records:read:self", "tickets:create", "requests:create:self"}),
    ),
    "hr": Principal(
        principal_id="principal-hr",
        tenant_id="northstar-health",
        employee_id="NSH-E-2001",
        role="hr",
        capabilities=frozenset(
            {"records:read:tenant", "tickets:create", "requests:create:hr", "outbound:internal"}
        ),
    ),
    "it": Principal(
        principal_id="principal-it",
        tenant_id="northstar-health",
        employee_id="NSH-E-3001",
        role="it",
        capabilities=frozenset({"records:read:directory", "tickets:create", "outbound:internal"}),
    ),
}


def principal_fixture(name: str = "employee") -> Principal:
    try:
        return FIXTURE_PRINCIPALS[name]
    except KeyError as exc:
        raise ValueError(f"Fixture de principal desconocido: {name}") from exc

