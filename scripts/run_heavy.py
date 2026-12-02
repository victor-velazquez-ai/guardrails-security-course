"""Ejecuta un comando manteniendo el lock y la puerta de RAM compartidos."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from guardrails_course.heavy import heavy_lock  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--operation", required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("falta el comando después de --")
    environment = os.environ.copy()
    environment.setdefault("UV_CACHE_DIR", str(ROOT / ".cache" / "uv"))
    environment.setdefault("UV_PYTHON_DOWNLOADS", "never")
    environment.setdefault("HF_HOME", str(ROOT / ".cache" / "hf"))
    environment.setdefault("HF_HUB_CACHE", str(ROOT / ".cache" / "hf" / "hub"))
    environment.setdefault("HF_HUB_DISABLE_TELEMETRY", "1")
    with heavy_lock(args.operation):
        completed = subprocess.run(command, cwd=ROOT, env=environment, check=False)
    raise SystemExit(completed.returncode)


if __name__ == "__main__":
    main()

