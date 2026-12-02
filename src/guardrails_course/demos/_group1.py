"""Arnés pequeño para las capturas de las secciones 1–3."""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..capture import write_capture_package
from ..heavy import heavy_lock

DemoResult = dict[str, Any]


def canonical_command(module_name: str, capture_dir: str | Path) -> str:
    return (
        f"uv run --frozen python -m {module_name} "
        f"--capture-dir {Path(capture_dir).as_posix()}"
    )


def run_demo_cli(
    lesson_id: str,
    module_name: str,
    build: Callable[[], DemoResult],
    *,
    provider: str = "none",
    model_id: str | None = None,
) -> int:
    """Ejecuta, imprime y captura exactamente una evidencia de lección."""
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--capture-dir", default=f"artifacts/captures/{lesson_id}"
    )
    args = parser.parse_args()
    command = canonical_command(module_name, args.capture_dir)
    started = time.perf_counter()
    try:
        with heavy_lock(f"capture-{lesson_id}") as lock_info:
            result = build()
        stdout = str(result.pop("stdout"))
        artifacts = dict(result.pop("artifacts", {}))
        key_values = dict(result.pop("key_values", {}))
        run_extra = {"heavy_lock": lock_info, **dict(result.pop("run_extra", {}))}
        actual_provider = str(result.pop("provider", provider))
        actual_model = result.pop("model_id", model_id)
        if result:
            raise ValueError(f"Campos de demo no consumidos: {sorted(result)}")
        print(stdout, end="" if stdout.endswith("\n") else "\n")
        write_capture_package(
            lesson_id,
            command=command,
            stdout=stdout,
            provider=actual_provider,
            model_id=actual_model,
            duration_seconds=time.perf_counter() - started,
            key_values=key_values,
            artifacts=artifacts,
            capture_dir=args.capture_dir,
            run_extra=run_extra,
        )
        return 0
    except Exception as exc:
        stderr = f"{type(exc).__name__}: {exc}\n"
        print(stderr, file=sys.stderr, end="")
        write_capture_package(
            lesson_id,
            command=command,
            stdout="",
            stderr=stderr,
            exit_code=1,
            provider=provider,
            model_id=model_id,
            duration_seconds=time.perf_counter() - started,
            capture_dir=args.capture_dir,
            artifacts={"failure.json": {"type": type(exc).__name__, "message": str(exc)}},
        )
        return 1


def json_text(value: Any) -> str:
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n"

