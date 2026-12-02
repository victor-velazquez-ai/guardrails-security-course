"""CLI y captura compartidos sólo por las demos de secciones 4 y 5."""

from __future__ import annotations

import argparse
import json
import time
from collections.abc import Mapping
from functools import wraps
from pathlib import Path
from typing import Any

from ..capture import write_capture_package
from ..heavy import heavy_lock


def parser_for(lesson_id: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=f"Demo {lesson_id}")
    parser.add_argument(
        "--capture-dir",
        type=Path,
        default=Path("artifacts") / "captures" / lesson_id,
    )
    return parser


def command_for(lesson_id: str, capture_dir: Path) -> str:
    module = lesson_id.replace("-", "_")
    return (
        f"uv run --frozen python -m guardrails_course.demos.{module} "
        f"--capture-dir {capture_dir.as_posix()}"
    )


def json_line(label: str, value: Any) -> str:
    return f"{label}=" + json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


def capture_locked(lesson_id: str):
    """Mantiene el lock pesado durante toda la ejecución capturada."""

    def decorate(function):
        @wraps(function)
        def wrapped(*args: Any, **kwargs: Any):
            with heavy_lock(f"capture {lesson_id}"):
                return function(*args, **kwargs)

        return wrapped

    return decorate


def capture_demo(
    lesson_id: str,
    *,
    capture_dir: Path,
    started: float,
    lines: list[str],
    key_values: Mapping[str, Any],
    artifacts: Mapping[str, Any],
    provider: str = "none",
    model_id: str | None = None,
    run_extra: Mapping[str, Any] | None = None,
) -> Path:
    stdout = "\n".join(lines) + "\n"
    print(stdout, end="")
    return write_capture_package(
        lesson_id,
        command=command_for(lesson_id, capture_dir),
        stdout=stdout,
        provider=provider,
        model_id=model_id,
        duration_seconds=time.perf_counter() - started,
        key_values=key_values,
        artifacts=artifacts,
        capture_dir=capture_dir,
        stdout_ansi=stdout,
        run_extra=run_extra,
    )
