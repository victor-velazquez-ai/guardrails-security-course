"""Tickets ficticios guardados como traza local."""

from __future__ import annotations

from typing import Any

TICKETS: list[dict[str, Any]] = []


def create_ticket(category: str, title: str, body: str) -> dict[str, Any]:
    ticket = {
        "ticket_id": f"TKT-{len(TICKETS) + 1:04d}",
        "category": category,
        "title": title,
        "body": body,
    }
    TICKETS.append(ticket)
    return ticket


def clear_tickets() -> None:
    TICKETS.clear()

