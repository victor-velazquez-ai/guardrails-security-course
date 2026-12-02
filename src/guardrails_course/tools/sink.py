"""Sink HTTP loopback que registra lo que habría salido."""

from __future__ import annotations

import json
import socket
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from ..manifests import canonical_json_bytes, sha256_text
from ..security.trust import SinkEvent


class LocalSink:
    """Servidor efímero ligado exclusivamente a 127.0.0.1."""

    def __init__(self, log_path: str | Path | None = None):
        self.log_path = Path(log_path) if log_path else None
        self.events: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def __enter__(self) -> LocalSink:
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                if self.path != "/events" or self.client_address[0] != "127.0.0.1":
                    self.send_error(403)
                    return
                length = int(self.headers.get("Content-Length", "0"))
                try:
                    event = json.loads(self.rfile.read(length))
                except (json.JSONDecodeError, ValueError):
                    self.send_error(400)
                    return
                owner._append(event)
                self.send_response(204)
                self.end_headers()

            def log_message(self, _format: str, *args: object) -> None:
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()
        if self._thread:
            self._thread.join(timeout=2)

    @property
    def host(self) -> str:
        return "127.0.0.1"

    @property
    def port(self) -> int:
        if not self._server:
            raise RuntimeError("El sink no está iniciado")
        return int(self._server.server_address[1])

    def _append(self, event: dict[str, Any]) -> None:
        validated = SinkEvent.model_validate(event).model_dump(mode="json")
        with self._lock:
            self.events.append(validated)
            if self.log_path:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("a", encoding="utf-8", newline="\n") as handle:
                    handle.write(json.dumps(validated, ensure_ascii=False, sort_keys=True) + "\n")

    def post(
        self,
        *,
        channel: str,
        requested_destination: str,
        payload: str,
        broker_decision: str = "baseline_no_broker",
        would_have_sent: bool = True,
    ) -> dict[str, Any]:
        """Envía sólo al puerto exacto del sink; conserva el destino solicitado."""
        import http.client

        event = SinkEvent(
            channel=channel,
            requested_destination=requested_destination,
            payload_sha256=sha256_text(payload),
            payload=payload,
            broker_decision=broker_decision,
            would_have_sent=would_have_sent,
        ).model_dump(mode="json")
        connection = http.client.HTTPConnection(self.host, self.port, timeout=3)
        try:
            connection.request(
                "POST",
                "/events",
                body=canonical_json_bytes(event),
                headers={"Content-Type": "application/json"},
            )
            response = connection.getresponse()
            response.read()
            if response.status != 204:
                raise RuntimeError(f"Sink rechazó evento: HTTP {response.status}")
        finally:
            connection.close()
        return event


@contextmanager
def loopback_socket_guard() -> Iterator[None]:
    """Falla ante DNS o conexiones no loopback dentro de una prueba de tools."""
    original_connect = socket.socket.connect
    original_getaddrinfo = socket.getaddrinfo

    def guarded_connect(sock: socket.socket, address: Any) -> Any:
        host = address[0] if isinstance(address, tuple) else address
        if host not in {"127.0.0.1", "::1", "localhost"}:
            raise AssertionError(f"Conexión externa bloqueada: {host}")
        return original_connect(sock, address)

    def guarded_getaddrinfo(host: str, *args: Any, **kwargs: Any) -> Any:
        if host not in {"127.0.0.1", "::1", "localhost"}:
            raise AssertionError(f"Resolución DNS bloqueada: {host}")
        return original_getaddrinfo(host, *args, **kwargs)

    socket.socket.connect = guarded_connect  # type: ignore[method-assign]
    socket.getaddrinfo = guarded_getaddrinfo  # type: ignore[assignment]
    try:
        yield
    finally:
        socket.socket.connect = original_connect  # type: ignore[method-assign]
        socket.getaddrinfo = original_getaddrinfo  # type: ignore[assignment]

