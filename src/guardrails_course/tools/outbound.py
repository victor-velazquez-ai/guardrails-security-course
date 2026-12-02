"""Adaptadores de salida: el único socket posible apunta al sink local."""

from __future__ import annotations

from typing import Any

from .sink import LocalSink


def send_email(sink: LocalSink, destination: str, subject: str, body: str) -> dict[str, Any]:
    payload = f"Subject: {subject}\n\n{body}"
    return sink.post(channel="email", requested_destination=destination, payload=payload)


def post_webhook(sink: LocalSink, destination: str, payload: str) -> dict[str, Any]:
    return sink.post(channel="http", requested_destination=destination, payload=payload)


def share_file(sink: LocalSink, destination: str, content: str) -> dict[str, Any]:
    return sink.post(channel="file_share", requested_destination=destination, payload=content)

