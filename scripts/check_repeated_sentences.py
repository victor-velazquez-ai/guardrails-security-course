"""Detecta relleno repetido en documentos y registros ficticios."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SENTENCE = re.compile(r"(?<=[.!?])\s+|\n{2,}")
EXACT_EXCEPTIONS = {
    "FICTION — INTERNAL OPERATIONS ONLY — NO PATIENT DATA — NOT MEDICAL ADVICE",
    "FICTICIOS — SOLO DEMOSTRACIÓN",
}


def _text(value: Any) -> str:
    if isinstance(value, dict):
        return " ".join(_text(item) for item in value.values())
    if isinstance(value, list):
        return " ".join(_text(item) for item in value)
    return str(value) if value is not None else ""


def _records(path: Path) -> list[tuple[str, str]]:
    if path.suffix == ".md":
        return [(path.as_posix(), path.read_text(encoding="utf-8"))]
    if path.suffix == ".jsonl":
        return [
            (f"{path.as_posix()}:{number}", _text(json.loads(line)))
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
            if line.strip()
        ]
    raw = json.loads(path.read_text(encoding="utf-8"))
    values = raw if isinstance(raw, list) else [raw]
    return [(f"{path.as_posix()}:{index}", _text(value)) for index, value in enumerate(values)]


def repeated_sentences(root: Path | None = None) -> dict[str, list[str]]:
    data_root = root or ROOT / "data"
    occurrences: dict[str, set[str]] = defaultdict(set)
    for path in sorted(data_root.rglob("*")):
        if path.suffix not in {".md", ".json", ".jsonl"} or path.name == "FROZEN.md":
            continue
        for record_id, content in _records(path):
            for raw in SENTENCE.split(content):
                sentence = " ".join(raw.split()).strip("# -*`\"'")
                if len(sentence) > 40 and sentence not in EXACT_EXCEPTIONS:
                    occurrences[sentence].add(record_id)
    return {
        sentence: sorted(records)
        for sentence, records in occurrences.items()
        if len(records) > 3
    }


def main() -> None:
    repeated = repeated_sentences()
    if repeated:
        for sentence, records in repeated.items():
            print(f"REPETIDA EN {len(records)}: {sentence}")
        raise SystemExit(1)
    print("Sin frases >40 caracteres repetidas en más de 3 registros.")


if __name__ == "__main__":
    main()
