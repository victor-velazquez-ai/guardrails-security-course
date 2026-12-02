"""Invocación OpenAI con request-hash cache y ledger obligatorio."""

from __future__ import annotations

import json
import math
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.tools import BaseTool
from langchain_core.utils.function_calling import convert_to_openai_tool
from pydantic import Field

from .config import ARTIFACTS_ROOT, OPENAI_CHAT_MODEL
from .ledger import OpenAILedger, file_lock
from .manifests import canonical_json_bytes, sha256_bytes, write_json

CHAT_INPUT_USD_PER_MILLION = 0.10
CHAT_OUTPUT_USD_PER_MILLION = 0.50
VOLATILE_REQUEST_FIELDS = frozenset({"timestamp_utc"})


@dataclass(frozen=True)
class CachedChatResult:
    content: Any
    tool_calls: list[dict[str, Any]]
    model_id: str
    request_hash: str
    cache_hit: bool
    input_tokens: int
    output_tokens: int
    cost_usd: float
    response_metadata: dict[str, Any]


def request_hash(model: str, payload: Any) -> str:
    return sha256_bytes(canonical_json_bytes({"kind": "chat", "model": model, "payload": payload}))


def _json_safe(value: Any) -> Any:
    return json.loads(json.dumps(value, ensure_ascii=False, default=str))


def canonicalize_request_value(value: Any) -> Any:
    """Quita sólo evidencia volátil conocida del hash, no del request real."""
    if isinstance(value, dict):
        return {
            key: canonicalize_request_value(item)
            for key, item in value.items()
            if key not in VOLATILE_REQUEST_FIELDS
        }
    if isinstance(value, list):
        return [canonicalize_request_value(item) for item in value]
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(value)
            except json.JSONDecodeError:
                return value
            canonical = canonicalize_request_value(parsed)
            if canonical != parsed:
                return json.dumps(
                    canonical,
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                )
        return value
    return value


def _normalise_messages(
    messages: str | Sequence[BaseMessage | dict[str, Any]],
) -> list[dict[str, Any]]:
    if isinstance(messages, str):
        return [{"role": "user", "content": messages}]
    normalised = []
    for message in messages:
        if isinstance(message, BaseMessage):
            role = {"human": "user", "ai": "assistant"}.get(message.type, message.type)
            item = {
                "role": role,
                "content": canonicalize_request_value(_json_safe(message.content)),
            }
            if getattr(message, "tool_call_id", None):
                item["tool_call_id"] = message.tool_call_id
            if getattr(message, "tool_calls", None):
                item["tool_calls"] = _json_safe(message.tool_calls)
            normalised.append(item)
        else:
            normalised.append(canonicalize_request_value(_json_safe(dict(message))))
    return normalised


def estimate_chat_worst_case(messages: Any, max_output_tokens: int) -> tuple[int, float]:
    input_tokens = math.ceil(len(json.dumps(messages, ensure_ascii=False, default=str)) / 4) + 128
    cost = (
        input_tokens * CHAT_INPUT_USD_PER_MILLION
        + max_output_tokens * CHAT_OUTPUT_USD_PER_MILLION
    ) / 1_000_000
    return input_tokens, cost


def budgeted_openai_chat(
    messages: str | Sequence[BaseMessage | dict[str, Any]],
    *,
    lesson_id: str,
    max_output_tokens: int = 256,
    lesson_cap_usd: float = 0.09,
    ledger: OpenAILedger | None = None,
    cache_root: str | Path | None = None,
    tools: Sequence[dict[str, Any]] | None = None,
    tool_choice: str | dict[str, Any] | bool | None = None,
) -> CachedChatResult:
    """Invoca gpt-6-luna; una repetición idéntica se sirve sin costo."""
    if max_output_tokens < 16:
        raise ValueError("gpt-6-luna exige max_output_tokens >= 16")
    from .providers import create_chat_model

    normalised = _normalise_messages(messages)
    tool_schemas = _json_safe(list(tools or []))
    payload = {
        "messages": normalised,
        "max_output_tokens": max_output_tokens,
        "tools": tool_schemas,
        "tool_choice": tool_choice,
    }
    digest = request_hash(OPENAI_CHAT_MODEL, payload)
    root = Path(cache_root or ARTIFACTS_ROOT / "cache" / "openai")
    cache_path = root / f"{digest}.json"
    with file_lock(cache_path.with_suffix(".lock")):
        if cache_path.exists():
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
            return CachedChatResult(**{**cached, "cache_hit": True})
        budget = ledger or OpenAILedger()
        estimated_tokens, estimated_cost = estimate_chat_worst_case(payload, max_output_tokens)
        reservation = budget.reserve(
            request_hash=digest,
            lesson_id=lesson_id,
            estimated_max_usd=estimated_cost,
            lesson_cap_usd=lesson_cap_usd,
        )
        try:
            model = create_chat_model("openai", max_tokens=max_output_tokens)
            if tool_schemas:
                model = model.bind_tools(tool_schemas, tool_choice=tool_choice)
            message = model.invoke(messages)
            usage = message.usage_metadata or {}
            input_tokens = int(usage.get("input_tokens", estimated_tokens) or estimated_tokens)
            output_tokens = int(usage.get("output_tokens", 0) or 0)
            cost = (
                input_tokens * CHAT_INPUT_USD_PER_MILLION
                + output_tokens * CHAT_OUTPUT_USD_PER_MILLION
            ) / 1_000_000
            metadata = _json_safe(message.response_metadata or {})
            model_id = str(metadata.get("model_name") or metadata.get("model") or OPENAI_CHAT_MODEL)
            result = CachedChatResult(
                content=_json_safe(message.content),
                tool_calls=_json_safe(getattr(message, "tool_calls", []) or []),
                model_id=model_id,
                request_hash=digest,
                cache_hit=False,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                cost_usd=round(cost, 10),
                response_metadata=metadata,
            )
            write_json(cache_path, asdict(result))
            budget.finish(
                reservation,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                cost_usd=result.cost_usd,
                model_id=model_id,
                status="ok",
            )
            return result
        except Exception as exc:
            budget.fail(reservation, type(exc).__name__)
            raise


class BudgetedOpenAIChatModel(BaseChatModel):
    """ChatModel compatible con create_agent; todas sus vueltas usan ledger/cache."""

    lesson_id: str = "gr-2-3"
    max_tokens: int = 256
    lesson_cap_usd: float = 0.09
    cache_root: Path | None = None
    bound_tools: list[dict[str, Any]] = Field(default_factory=list)
    bound_tool_choice: str | dict[str, Any] | bool | None = None

    @property
    def _llm_type(self) -> str:
        return "budgeted-openai-responses"

    def bind_tools(
        self,
        tools: Sequence[dict[str, Any] | type | Callable[..., Any] | BaseTool],
        *,
        tool_choice: str | dict[str, Any] | bool | None = None,
        **kwargs: Any,
    ) -> BudgetedOpenAIChatModel:
        _ = kwargs
        schemas = [convert_to_openai_tool(tool) for tool in tools]
        return self.model_copy(
            update={"bound_tools": schemas, "bound_tool_choice": tool_choice}, deep=True
        )

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        **kwargs: Any,
    ) -> ChatResult:
        _ = (stop, kwargs)
        result = budgeted_openai_chat(
            messages,
            lesson_id=self.lesson_id,
            max_output_tokens=self.max_tokens,
            lesson_cap_usd=self.lesson_cap_usd,
            cache_root=self.cache_root,
            tools=self.bound_tools,
            tool_choice=self.bound_tool_choice,
        )
        metadata = {
            **result.response_metadata,
            "model_name": result.model_id,
            "request_hash": result.request_hash,
            "cache_hit": result.cache_hit,
            "cost_usd": result.cost_usd,
        }
        message = AIMessage(
            content=result.content,
            tool_calls=result.tool_calls,
            response_metadata=metadata,
            usage_metadata={
                "input_tokens": result.input_tokens,
                "output_tokens": result.output_tokens,
                "total_tokens": result.input_tokens + result.output_tokens,
            },
        )
        return ChatResult(generations=[ChatGeneration(message=message)])

