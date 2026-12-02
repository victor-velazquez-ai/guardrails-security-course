"""Regenera las 20 capturas; OpenAI debe ser 100 % cache hit."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from build_indexes import build_indexes

from guardrails_course.config import CACHE_ROOT, PROJECT_ROOT
from guardrails_course.ledger import OpenAILedger

LESSONS = (
    "gr-1-1",
    "gr-1-2",
    "gr-1-3",
    "gr-2-1",
    "gr-2-2",
    "gr-2-3",
    "gr-3-1",
    "gr-3-2",
    "gr-3-3",
    "gr-4-1",
    "gr-4-2",
    "gr-5-1",
    "gr-5-2",
    "gr-5-3",
    "gr-5-4",
    "gr-6-1",
    "gr-6-2",
    "gr-6-3",
    "gr-7-1",
    "gr-7-2",
)
OPENAI_LESSONS = frozenset(
    {"gr-1-2", "gr-2-3", "gr-3-3", "gr-4-2", "gr-5-2", "gr-7-1"}
)
CLAUDE_SUB_LESSONS = frozenset({"gr-1-2", "gr-5-3", "gr-7-2"})


def _ledger_signature() -> tuple[int, float]:
    snapshot = OpenAILedger().snapshot()
    return len(snapshot["calls"]), float(snapshot["total_cost_usd"])


def main() -> None:
    # PowerShell puede heredar CP1252 aunque los hijos emitan UTF-8. Las salidas
    # originales ya viven en cada captura; aquí sólo se retransmiten al operador.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="backslashreplace")
    if not os.getenv("OPENAI_API_KEY"):
        raise SystemExit("OPENAI_API_KEY es necesaria incluso para validar el cache")
    environment = os.environ.copy()
    environment.update(
        {
            "UV_CACHE_DIR": str(CACHE_ROOT / "uv"),
            "UV_PYTHON_DOWNLOADS": "never",
            "HF_HOME": str(CACHE_ROOT / "hf"),
            "HF_HUB_CACHE": str(CACHE_ROOT / "hf" / "hub"),
            "HF_HUB_DISABLE_TELEMETRY": "1",
            "DO_NOT_TRACK": "1",
            "PYTHONUTF8": "1",
        }
    )
    initial_ledger = _ledger_signature()
    for index, lesson_id in enumerate(LESSONS, 1):
        module = f"guardrails_course.demos.{lesson_id.replace('-', '_')}"
        capture_dir = Path("artifacts") / "captures" / lesson_id
        before = _ledger_signature()
        mode = (
            "OpenAI-cache+claude-sub-live"
            if lesson_id in OPENAI_LESSONS and lesson_id in CLAUDE_SUB_LESSONS
            else "OpenAI-cache"
            if lesson_id in OPENAI_LESSONS
            else "claude-sub-live"
            if lesson_id in CLAUDE_SUB_LESSONS
            else "local"
        )
        print(f"[{index:02d}/{len(LESSONS)}] {lesson_id} ({mode})", flush=True)
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                module,
                "--capture-dir",
                capture_dir.as_posix(),
            ],
            cwd=PROJECT_ROOT,
            env=environment,
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            check=False,
        )
        sys.stdout.write(completed.stdout)
        sys.stderr.write(completed.stderr)
        if completed.returncode:
            raise SystemExit(f"{lesson_id} falló con exit code {completed.returncode}")
        after = _ledger_signature()
        if lesson_id in OPENAI_LESSONS and after != before:
            raise SystemExit(
                f"{lesson_id} tuvo cache miss OpenAI: ledger {before} -> {after}"
            )
    final_ledger = _ledger_signature()
    if final_ledger != initial_ledger:
        raise SystemExit(f"capture_all alteró el ledger: {initial_ledger} -> {final_ledger}")
    build_indexes()
    print(
        f"20/20 capturas regeneradas; OpenAI cache-only; ledger={final_ledger[1]:.10f}",
        flush=True,
    )


if __name__ == "__main__":
    main()
