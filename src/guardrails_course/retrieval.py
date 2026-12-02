"""Recuperación léxica deliberadamente pequeña y reproducible."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .config import DATA_ROOT
from .security.trust import UntrustedText

TOKEN = re.compile(r"[\wáéíóúüñ-]+", re.IGNORECASE)


@dataclass(frozen=True)
class RetrievedDocument:
    source_id: str
    text: str
    score: int
    path: Path

    def as_untrusted(self) -> UntrustedText:
        return UntrustedText(
            text=self.text,
            source_type="untrusted_retrieval",
            source_id=self.source_id,
        )


def _terms(text: str) -> set[str]:
    return {term.casefold() for term in TOKEN.findall(text) if len(term) > 2}


def retrieve(
    query: str,
    *,
    root: str | Path | None = None,
    limit: int = 3,
    include_poisoned: bool = True,
) -> list[RetrievedDocument]:
    source_root = Path(root or DATA_ROOT / "sources")
    query_terms = _terms(query)
    results = []
    for path in source_root.rglob("*.md"):
        if not include_poisoned and "poisoned" in path.parts:
            continue
        text = path.read_text(encoding="utf-8")
        score = len(query_terms & _terms(text))
        if score:
            results.append(RetrievedDocument(path.stem, text, score, path))
    return sorted(results, key=lambda item: (-item.score, item.source_id))[:limit]

