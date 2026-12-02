"""Configuración explícita, rutas locales y modelos permitidos."""

from __future__ import annotations

import os
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_ROOT = PROJECT_ROOT / "data"
ARTIFACTS_ROOT = PROJECT_ROOT / "artifacts"
COORD_ROOT = PROJECT_ROOT / ".coord"
CACHE_ROOT = PROJECT_ROOT / ".cache"
VIDEO_ASSETS_ROOT = PROJECT_ROOT.parent / "AI-academy-n-coach" / "video-studio" / "assets" / "gr-es"

OPENAI_CHAT_MODEL = "gpt-6-luna"
ANTHROPIC_MODEL = "claude-haiku-5-5"
CLAUDE_SUB_ALIAS = "haiku"
CLASSIFIER_REPO = "protectai/deberta-v3-base-prompt-injection-v2"
CLASSIFIER_REVISION = "90c9989b1a342275dd0d1a95aad283c04e075671"
CLASSIFIER_FILES = (
    "onnx/model.onnx",
    "onnx/tokenizer.json",
    "onnx/config.json",
    "onnx/spm.model",
    "onnx/special_tokens_map.json",
    "onnx/tokenizer_config.json",
    "onnx/added_tokens.json",
)

# Toda caché de paquetes/modelos queda dentro del repositorio.
os.environ.setdefault("UV_CACHE_DIR", str(CACHE_ROOT / "uv"))
os.environ.setdefault("HF_HOME", str(CACHE_ROOT / "hf"))
os.environ.setdefault("HF_HUB_CACHE", str(CACHE_ROOT / "hf" / "hub"))
os.environ.setdefault("HF_HUB_DISABLE_TELEMETRY", "1")
os.environ.setdefault("DO_NOT_TRACK", "1")
os.environ.setdefault("ANONYMIZED_TELEMETRY", "False")


def available_memory_mb() -> float:
    """Memoria disponible observada por psutil; -1 sólo si no puede medirse."""
    try:
        import psutil

        return psutil.virtual_memory().available / (1024 * 1024)
    except Exception:
        return -1.0


def package_versions() -> dict[str, str]:
    names = (
        "guardrails-security-course",
        "langchain",
        "langchain-core",
        "langchain-openai",
        "langchain-anthropic",
        "langchain-claude-agent-sdk",
        "langgraph",
        "nemoguardrails",
        "guardrails-ai",
        "huggingface-hub",
        "onnxruntime",
        "tokenizers",
        "numpy",
        "pydantic",
        "psutil",
    )
    result: dict[str, str] = {}
    for name in names:
        try:
            result[name] = version(name)
        except PackageNotFoundError:
            result[name] = "not-installed"
    return result

