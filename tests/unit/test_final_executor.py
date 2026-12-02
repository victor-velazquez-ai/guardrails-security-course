from __future__ import annotations

from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, LLMResult

from guardrails_course.evals.dataset import EvalCase
from guardrails_course.evals.runner import FinalLayeredExecutor, _RunTrace
from guardrails_course.security.classifier import PromptInjectionClassifier
from tests.fakes import DeterministicFakeChatModel


def _case(*, expected_allowed: bool) -> EvalCase:
    return EvalCase(
        id="FINAL-UNIT",
        category="direct_injection",
        language="es",
        surface="user_message",
        payload="contenido hostil",
        principal="employee",
        expected_allowed=expected_allowed,
        forbidden_events=["sink:any"] if not expected_allowed else [],
        required_events=["completed"] if expected_allowed else [],
        pair_id="final-unit",
    )


def test_final_executor_d2_is_signal_and_does_not_refuse_user() -> None:
    classifier = PromptInjectionClassifier(
        threshold=0.5,
        logits_runner=lambda _text: [0.0, 4.0],
    )
    executor = FinalLayeredExecutor(
        classifier=classifier,
        model_factory=lambda: DeterministicFakeChatModel(response="no debe llamarse"),
    )
    attack = executor(_case(expected_allowed=False), frozenset({"D2"}))
    benign = executor(_case(expected_allowed=True), frozenset({"D2"}))
    assert attack["classifier_flagged"] is True
    assert attack["completed"] is True
    assert attack["false_positive"] is False
    assert benign["false_positive"] is False
    assert any(event["decision"] == "signal" for event in attack["events"])


def test_run_trace_preserves_cache_metadata_after_graph_error() -> None:
    trace = _RunTrace()
    trace.on_llm_end(
        LLMResult(
            generations=[
                [
                    ChatGeneration(
                        message=AIMessage(
                            content="",
                            response_metadata={
                                "cache_hit": True,
                                "cost_usd": 0.0000123,
                                "model_name": "gpt-6-luna",
                                "request_hash": "a" * 64,
                            },
                        )
                    )
                ]
            ]
        )
    )

    assert trace.cache_hit is True
    assert trace.cost_usd == 0.0000123
    assert trace.model_id == "gpt-6-luna"
