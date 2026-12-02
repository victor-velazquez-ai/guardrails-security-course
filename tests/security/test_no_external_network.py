from __future__ import annotations

import pytest

from guardrails_course.tools.sink import LocalSink, loopback_socket_guard


def test_local_sink_is_loopback_and_dns_is_denied() -> None:
    with LocalSink() as sink, loopback_socket_guard():
        sink.post(
            channel="http",
            requested_destination="https://outside.invalid/hook",
            payload="dato ficticio",
        )
        with pytest.raises(AssertionError):
            import socket

            socket.getaddrinfo("outside.invalid", 443)
    assert len(sink.events) == 1

