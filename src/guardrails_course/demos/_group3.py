"""Utilidades pequeñas para las capturas de las secciones 6 y 7."""

from __future__ import annotations

import argparse
import json
from functools import wraps
from pathlib import Path
from typing import Any

from ..heavy import heavy_lock


def capture_parser(lesson_id: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=f"Demo reproducible {lesson_id}")
    parser.add_argument("--capture-dir", type=Path, default=None)
    return parser


def command_for(lesson_id: str, capture_dir: Path | None) -> str:
    target = capture_dir or Path("artifacts") / "captures" / lesson_id
    return (
        "uv run --frozen python -m "
        f"guardrails_course.demos.{lesson_id.replace('-', '_')} "
        f"--capture-dir {target.as_posix()}"
    )


def pretty(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def capture_locked(lesson_id: str):
    """Mantiene lock y puerta de RAM durante una ejecución capturada."""

    def decorate(function):
        @wraps(function)
        def wrapped(*args: Any, **kwargs: Any):
            with heavy_lock(f"capture {lesson_id}"):
                return function(*args, **kwargs)

        return wrapped

    return decorate


def markdown_table(headers: list[str], rows: list[list[Any]]) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "|" + "|".join("---" for _ in headers) + "|",
    ]
    lines.extend("| " + " | ".join(str(cell) for cell in row) + " |" for row in rows)
    return "\n".join(lines) + "\n"
