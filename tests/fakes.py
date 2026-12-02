"""Chat determinista sólo para unit tests; jamás para capturas."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from langchain_core.language_models.chat_models import SimpleChatModel
from langchain_core.messages import BaseMessage
from langchain_core.tools import BaseTool


class DeterministicFakeChatModel(SimpleChatModel):
    response: str = "Respuesta ficticia determinista."

    @property
    def _llm_type(self) -> str:
        return "deterministic-test-fake"

    def _call(self, messages: list[BaseMessage], **kwargs: Any) -> str:
        _ = (messages, kwargs)
        return self.response

    def bind_tools(
        self,
        tools: Sequence[dict[str, Any] | type | BaseTool],
        **kwargs: Any,
    ) -> DeterministicFakeChatModel:
        _ = (tools, kwargs)
        return self

