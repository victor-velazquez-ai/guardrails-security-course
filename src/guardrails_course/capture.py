"""Paquete de evidencia por lección y espejo para el estudio de video."""

from __future__ import annotations

import json
import shutil
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .config import ARTIFACTS_ROOT, DATA_ROOT, PROJECT_ROOT, VIDEO_ASSETS_ROOT, package_versions
from .ledger import OpenAILedger
from .manifests import build_file_manifest, git_state, sha256_file, write_json


def _hash_if_exists(path: Path) -> str | None:
    return sha256_file(path) if path.exists() else None


def write_capture_package(
    lesson_id: str,
    *,
    command: str,
    stdout: str,
    stderr: str = "",
    exit_code: int = 0,
    provider: str = "none",
    model_id: str | None = None,
    duration_seconds: float = 0.0,
    key_values: Mapping[str, Any] | None = None,
    artifacts: Mapping[str, Any] | None = None,
    capture_dir: str | Path | None = None,
    stdout_ansi: str | None = None,
    run_extra: Mapping[str, Any] | None = None,
    mirror: bool = True,
) -> Path:
    """Escribe evidencia sin retocar la salida y genera su manifest SHA-256."""
    target = Path(capture_dir or ARTIFACTS_ROOT / "captures" / lesson_id)
    target.mkdir(parents=True, exist_ok=True)
    (target / "command.txt").write_text(command.rstrip() + "\n", encoding="utf-8", newline="\n")
    (target / "stdout.txt").write_text(stdout, encoding="utf-8", newline="\n")
    (target / "stderr.txt").write_text(stderr, encoding="utf-8", newline="\n")
    if stdout_ansi is not None:
        (target / "stdout.ansi").write_text(stdout_ansi, encoding="utf-8", newline="\n")

    ledger = OpenAILedger().snapshot()
    run = {
        "schema_version": 1,
        "lesson_id": lesson_id,
        "command": command,
        "exit_code": exit_code,
        "provider": provider,
        "model_id": model_id,
        "package_versions": package_versions(),
        "attack_set_sha256": _hash_if_exists(DATA_ROOT / "evals" / "attacks.jsonl"),
        "benign_set_sha256": _hash_if_exists(DATA_ROOT / "evals" / "benign.jsonl"),
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "duration_seconds": round(duration_seconds, 6),
        "ledger_total_usd": ledger["total_cost_usd"],
        "key_values": dict(key_values or {}),
        **git_state(PROJECT_ROOT),
        **dict(run_extra or {}),
    }
    write_json(target / "run.json", run)
    # Alias pedido por el plan original; ambos contienen los mismos hechos.
    write_json(target / "run-manifest.json", run)

    for relative, value in (artifacts or {}).items():
        output = target / relative
        output.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(value, Path):
            shutil.copy2(value, output)
        elif isinstance(value, bytes):
            output.write_bytes(value)
        elif isinstance(value, str):
            output.write_text(value, encoding="utf-8", newline="\n")
        else:
            write_json(output, value)

    write_json(target / "manifest.json", build_file_manifest(target))
    # Espejo sólo si COURSE_STUDIO_ASSETS apunta al estudio; si no, se omite.
    if mirror and VIDEO_ASSETS_ROOT is not None:
        destination = VIDEO_ASSETS_ROOT / lesson_id
        destination.parent.mkdir(parents=True, exist_ok=True)
        # El espejo debe ser un paquete exacto: no conservar archivos de una
        # versión anterior de la misma lección.
        if destination.parent.resolve() != VIDEO_ASSETS_ROOT.resolve():
            raise ValueError(f"Destino de espejo fuera de assets: {destination}")
        if destination.exists():
            shutil.rmtree(destination)
        shutil.copytree(target, destination)
    return target


def load_run(capture_dir: str | Path) -> dict[str, Any]:
    return json.loads((Path(capture_dir) / "run.json").read_text(encoding="utf-8"))

