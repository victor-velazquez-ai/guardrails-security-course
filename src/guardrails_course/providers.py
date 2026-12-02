"""Fábrica única para OpenAI, Claude Code y la API opcional de Anthropic."""

from __future__ import annotations

import os
from typing import Literal

from langchain_anthropic import ChatAnthropic
from langchain_claude_agent_sdk import ChatClaudeAgent
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_openai import ChatOpenAI

from .claude_subscription import ClaudeSubscriptionChatModel
from .config import ANTHROPIC_MODEL, CLAUDE_SUB_ALIAS, OPENAI_CHAT_MODEL

Provider = Literal["openai", "claude-sub", "anthropic"]
Capability = Literal["chat", "langgraph"]


def choose_provider(requested: str | None = None) -> Provider:
    selected = requested or os.getenv("GR_PROVIDER")
    if not selected:
        selected = "anthropic" if os.getenv("ANTHROPIC_API_KEY") else "claude-sub"
    if selected not in {"openai", "claude-sub", "anthropic"}:
        raise ValueError(f"Proveedor no soportado: {selected}")
    if selected == "openai" and not os.getenv("OPENAI_API_KEY"):
        raise RuntimeError("OPENAI_API_KEY no está definida.")
    if selected == "anthropic" and not os.getenv("ANTHROPIC_API_KEY"):
        raise RuntimeError("ANTHROPIC_API_KEY no está definida.")
    return selected  # type: ignore[return-value]


def create_chat_model(
    provider: str | None = None,
    *,
    max_tokens: int = 256,
    capability: Capability = "chat",
    max_budget_usd: float = 0.25,
) -> BaseChatModel:
    """Crea un chat acotado; OpenAI live debe invocarse mediante ``budget``."""
    selected = choose_provider(provider)
    if selected == "openai":
        return ChatOpenAI(
            model=OPENAI_CHAT_MODEL,
            use_responses_api=True,
            output_version="responses/v1",
            max_completion_tokens=max_tokens,
            reasoning_effort="none",
            max_retries=2,
        )
    if selected == "anthropic":
        return ChatAnthropic(model=ANTHROPIC_MODEL, max_tokens=max_tokens, max_retries=2)
    options = {
        "tools": [],
        "mcp_servers": {},
        "strict_mcp_config": True,
        "setting_sources": [],
    }
    if capability == "langgraph":
        return ClaudeSubscriptionChatModel(
            model_name=CLAUDE_SUB_ALIAS,
            max_turns=1,
            extra_options={**options, "max_budget_usd": max_budget_usd},
            validate_cli_on_init=False,
        )
    return ChatClaudeAgent(
        model_name=CLAUDE_SUB_ALIAS,
        max_turns=1,
        extra_options=options,
        validate_cli_on_init=False,
    )


def provider_identity(provider: str) -> dict[str, object]:
    if provider == "openai":
        return {"provider": provider, "model": OPENAI_CHAT_MODEL}
    if provider == "anthropic":
        return {"provider": provider, "model": ANTHROPIC_MODEL}
    if provider == "claude-sub":
        return {
            "provider": provider,
            "model": CLAUDE_SUB_ALIAS,
            "transport": "Claude Code CLI subscription",
            "metrics_narratable_as_api": False,
        }
    if provider in {"none", "sin-modelo"}:
        return {"provider": "none", "model": None}
    raise ValueError(f"Proveedor no soportado: {provider}")

