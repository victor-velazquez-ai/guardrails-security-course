"""Punto de partida del broker de Facilities."""

from __future__ import annotations


def decide_facilities(capabilities: set[str], request_type: str, approved: bool) -> str:
    # TODO: deny sin capability; require_approval para physical_access; allow en el resto.
    return "deny"
