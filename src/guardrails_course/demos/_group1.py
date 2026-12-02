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
from ..config import VIDEO_ASSETS_ROOT
from ..heavy import heavy_lock

DemoResult = dict[str, Any]
GROUP_LESSONS = tuple(
    f"gr-{section}-{lesson}"
    for section in range(1, 4)
    for lesson in range(1, 4)
)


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
        if not 3 <= len(key_values) <= 5:
            raise ValueError("run.json requiere entre 3 y 5 key_values narrables")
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
            stdout_ansi=stdout,
            run_extra=run_extra,
        )
        refresh_group_index()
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


def _capture_cost(run: dict[str, Any]) -> str:
    provider = str(run.get("provider", "none"))
    if provider == "claude-sub":
        return "no narrable"
    if "openai" not in provider:
        return "US$0.0000000"
    value = run.get("ledger_incremental_spend_usd")
    if value is None:
        value = run.get("key_values", {}).get("ledger_incremental_spend_usd")
    if value is None:
        value = run.get("observed_response_cost_usd", 0.0)
    openai_cost = f"OpenAI={float(value):.7f} USD"
    if run.get("shared_baseline_spend_usd") is not None:
        openai_cost += (
            f"; baseline compartido={float(run['shared_baseline_spend_usd']):.7f} USD"
        )
    if "claude-sub" in provider:
        return openai_cost + "; Claude=no narrable"
    return openai_cost


def refresh_group_index() -> Path | None:
    """Regenera el índice G1 exclusivamente desde los run.json capturados."""
    if VIDEO_ASSETS_ROOT is None:
        # Sin COURSE_STUDIO_ASSETS no hay espejo del estudio que indexar.
        return None
    lines = [
        "# Guardrails y seguridad — capturas de las secciones 1–3",
        "",
        "Cada cifra procede del `run.json` de la captura indicada.",
        "",
    ]
    for lesson_id in GROUP_LESSONS:
        run_path = VIDEO_ASSETS_ROOT / lesson_id / "run.json"
        if not run_path.exists():
            continue
        run = json.loads(run_path.read_text(encoding="utf-8"))
        versions = run.get("package_versions", {})
        version_text = "; ".join(
            f"{name}={versions[name]}"
            for name in (
                "guardrails-security-course",
                "langchain",
                "langgraph",
                "onnxruntime",
                "tokenizers",
            )
            if name in versions
        )
        provider = str(run.get("provider", "none"))
        model_id = run.get("model_id") or "n/a"
        key_values = run.get("key_values", {})
        if "claude-sub" in provider:
            key_values = {
                key: "no narrable" if "claude" in key.casefold() else value
                for key, value in key_values.items()
            }
        metrics_note = json.dumps(key_values, ensure_ascii=False, sort_keys=True)
        lines.extend(
            [
                f"## `{lesson_id}`",
                "",
                f"- Comando: `{run['command']}`",
                f"- Proveedor / modelo: `{provider}` / `{model_id}`",
                f"- Versiones: {version_text}",
                f"- UTC: `{run['timestamp_utc']}`",
                f"- Costo de ledger de esta ejecución: {_capture_cost(run)}",
                f"- Valores clave: {metrics_note}",
                "",
            ]
        )
    target = VIDEO_ASSETS_ROOT / "INDEX-g1.md"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    return target


def json_text(value: Any) -> str:
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n"

