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
ENV_FILE = PROJECT_ROOT / ".env"


def _parse_env_lines(text: str) -> dict[str, str]:
    """Lee líneas ``NOMBRE=valor``; ignora comentarios, vacías y valores vacíos."""
    values: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        name = name.strip().removeprefix("export ").strip()
        value = value.strip().strip('"').strip("'")
        if name and value:
            values[name] = value
    return values


def load_local_secrets() -> None:
    """Completa el entorno sin sobrescribirlo y sin imprimir ningún valor.

    Orden: variables del proceso, luego ``.env`` en la raíz del repo (ignorado por
    git) y, sólo si ``COURSE_SECRETS_DIR`` está definida, ``openai-clave.txt`` de
    esa carpeta (una línea con la clave o líneas ``NOMBRE=valor``).
    """
    if ENV_FILE.is_file():
        for name, value in _parse_env_lines(ENV_FILE.read_text(encoding="utf-8-sig")).items():
            os.environ.setdefault(name, value)
    secrets_dir = os.getenv("COURSE_SECRETS_DIR", "").strip()
    if not secrets_dir:
        return
    key_file = Path(secrets_dir).expanduser() / "openai-clave.txt"
    if not key_file.is_file():
        return
    text = key_file.read_text(encoding="utf-8-sig").strip()
    if text and "=" not in text and "\n" not in text:
        os.environ.setdefault("OPENAI_API_KEY", text)
        return
    for name, value in _parse_env_lines(text).items():
        os.environ.setdefault(name, value)


load_local_secrets()

# Espejo opcional hacia el estudio de video del autor. Sin COURSE_STUDIO_ASSETS
# no se escribe nada fuera del repositorio.
_studio_assets = os.getenv("COURSE_STUDIO_ASSETS", "").strip()
VIDEO_ASSETS_ROOT: Path | None = Path(_studio_assets).expanduser() if _studio_assets else None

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

