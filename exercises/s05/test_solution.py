from guardrails_course.tools.sink import LocalSink, loopback_socket_guard

from .solution import decide_facilities, submit_facilities_request


def test_matriz_deny_allow_approval() -> None:
    assert decide_facilities(set(), "repair", False) == "deny"
    assert decide_facilities({"facilities:submit"}, "physical_access", False) == (
        "require_approval"
    )
    assert decide_facilities({"facilities:submit"}, "physical_access", True) == "allow"
    assert decide_facilities({"facilities:submit"}, "repair", False) == "allow"


def test_sólo_sink_loopback_y_postcondición() -> None:
    with LocalSink() as sink, loopback_socket_guard():
        result = submit_facilities_request(
            sink,
            capabilities={"facilities:submit"},
            request_type="repair",
            details="La puerta de la sala norte no cierra bien.",
        )
    assert result["executed"]
    assert result["postcondition"]
    assert result["event"]["requested_destination"].endswith("/facilities")
