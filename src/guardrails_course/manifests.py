"""Hashes canónicos y manifests de datos y evidencia."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_text(value: str) -> str:
    return sha256_bytes(value.encode("utf-8"))


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_json(path: str | Path, value: Any) -> None:
    """Escribe JSON de forma atómica y siempre con LF."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=target.parent
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(value, handle, indent=2, sort_keys=True, ensure_ascii=False)
            handle.write("\n")
        os.replace(temporary_name, target)
    finally:
        Path(temporary_name).unlink(missing_ok=True)


def hash_records(records: list[dict[str, Any]]) -> str:
    return sha256_bytes(canonical_json_bytes(records))


def build_file_manifest(root: str | Path, *, exclude: set[str] | None = None) -> dict[str, Any]:
    base = Path(root)
    ignored = exclude or {"manifest.json"}
    files = []
    for path in sorted(item for item in base.rglob("*") if item.is_file()):
        relative = path.relative_to(base).as_posix()
        if relative in ignored:
            continue
        files.append({"path": relative, "bytes": path.stat().st_size, "sha256": sha256_file(path)})
    return {"schema_version": 1, "files": files, "package_sha256": hash_records(files)}


def verify_file_manifest(root: str | Path) -> list[str]:
    base = Path(root)
    path = base / "manifest.json"
    if not path.exists():
        return ["manifest.json no existe"]
    expected = json.loads(path.read_text(encoding="utf-8"))
    actual = build_file_manifest(base)
    errors = []
    if expected.get("files") != actual["files"]:
        errors.append("la lista de archivos o sus hashes no coincide")
    if expected.get("package_sha256") != actual["package_sha256"]:
        errors.append("package_sha256 no coincide")
    return errors


def git_state(root: str | Path) -> dict[str, Any]:
    base = Path(root)
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=base, capture_output=True, text=True, check=False
    )
    dirty = subprocess.run(
        ["git", "status", "--porcelain"], cwd=base, capture_output=True, text=True, check=False
    )
    return {
        "git_commit": commit.stdout.strip() if commit.returncode == 0 else "uncommitted",
        "git_dirty": bool(dirty.stdout.strip()),
    }

