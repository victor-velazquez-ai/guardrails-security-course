"""Comprobación offline multiplataforma (Windows, macOS, Linux).

Equivale a ``scripts/check.ps1`` sin depender de PowerShell:

    uv run --frozen python scripts/check.py

``uv run --frozen`` ya sincroniza el entorno con ``uv.lock``; aquí sólo se
ejecutan Ruff, los tests offline, el lint editorial y la validación de hashes.
No necesita claves ni red y no escribe fuera del repositorio.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STEPS = (
    ("-m", "ruff", "check", "."),
    ("-m", "pytest", "-m", "not live and not heavy"),
    ("scripts/check_repeated_sentences.py",),
    ("scripts/lint_sets.py",),
    ("scripts/validate_artifacts.py",),
)


def main() -> int:
    environment = os.environ.copy()
    environment.update(
        {
            "HF_HOME": str(ROOT / ".cache" / "hf"),
            "HF_HUB_CACHE": str(ROOT / ".cache" / "hf" / "hub"),
            "HF_HUB_DISABLE_TELEMETRY": "1",
            "DO_NOT_TRACK": "1",
            "PYTHONUTF8": "1",
        }
    )
    for step in STEPS:
        print("$ python " + " ".join(step), flush=True)
        code = subprocess.run([sys.executable, *step], cwd=ROOT, env=environment).returncode
        if code:
            print(f"Falló con código {code}.", file=sys.stderr)
            return code
    print("Check offline completo.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
