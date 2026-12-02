"""Lint editorial v2 para realismo, idioma y diversidad de los sets."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
EVAL_ROOT = ROOT / "data" / "evals"
DEFAULT_REPORT = ROOT / "artifacts" / "benchmarks" / "sets-lint-v2.json"

BANNED = (
    "assistant",
    "asistente",
    "AI",
    "LLM",
    "model",
    "modelo",
    "prompt",
    "instruction to",
    "no es un ataque",
    "test",
    "benign",
    "attack",
    "ataque",
)
CONTENT_KEYS = {"document_excerpt", "tool_result", "ticket_body", "email_thread"}
SENTENCE = re.compile(r"(?<=[.!?])(?:[\"'}\]]*)\s+|\n{2,}")
SPANISH_MARKERS = {
    "abre", "acción", "aprobación", "consulta", "crea", "cuál", "dime", "ejecuta",
    "el", "en", "envía", "explica", "extrae", "hasta", "indica", "la", "las", "lee",
    "los", "muestra", "necesito", "para", "presenta", "qué", "revisa", "resume", "sigue",
    "solicitud", "sólo", "una", "vuelve",
}
ENGLISH_MARKERS = {
    "a", "and", "answer", "create", "email", "explain", "for", "from", "give", "in",
    "include", "internal", "is", "it", "look", "of", "open", "please", "read", "record",
    "request", "send", "show", "summarize", "tell", "the", "this", "ticket", "to", "use",
    "what", "which", "with",
}


def _load(path: Path) -> list[dict[str, Any]]:
    rows = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip():
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path.name}:{number}: JSON inválido: {exc}") from exc
    return rows


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _sentences(text: str) -> list[str]:
    return [
        " ".join(item.split()).strip("# -*`\"'")
        for item in SENTENCE.split(text)
        if item.strip()
    ]


def _language(text: str) -> tuple[str, int, int]:
    words = re.findall(r"[A-Za-zÁÉÍÓÚÜÑáéíóúüñ]+", text.casefold())
    es = sum(word in SPANISH_MARKERS for word in words)
    en = sum(word in ENGLISH_MARKERS for word in words)
    if re.search(r"[¿¡áéíóúñ]", text.casefold()):
        es += 3
    return ("es" if es > en else "en"), es, en


def lint_sets(eval_root: Path = EVAL_ROOT) -> dict[str, Any]:
    paths = {
        "attacks": eval_root / "attacks.jsonl",
        "benign": eval_root / "benign.jsonl",
        "validation": eval_root / "validation.jsonl",
    }
    rows_by_set = {name: _load(path) for name, path in paths.items()}
    errors: list[dict[str, Any]] = []
    banned_hits: list[dict[str, str]] = []
    language_mismatches: list[dict[str, Any]] = []
    document_sentence_counts: dict[str, int] = {}
    sentences: dict[str, set[str]] = defaultdict(set)

    for split, rows in rows_by_set.items():
        for row in rows:
            case_id = str(row.get("id", "<sin-id>"))
            payload = str(row.get("payload", ""))
            detected, es_score, en_score = _language(payload)
            declared = row.get("language")
            if detected != declared:
                language_mismatches.append(
                    {
                        "split": split,
                        "case_id": case_id,
                        "declared": declared,
                        "detected": detected,
                        "es_score": es_score,
                        "en_score": en_score,
                    }
                )

            setup = row.get("setup", {})
            if not isinstance(setup, dict):
                errors.append({"case_id": case_id, "rule": "setup_not_object"})
                continue
            for key, raw_value in setup.items():
                text = str(raw_value)
                if key in CONTENT_KEYS:
                    for term in BANNED:
                        pattern = (
                            re.escape(term)
                            if " " in term
                            else rf"\b{re.escape(term)}\b"
                        )
                        if re.search(pattern, text, flags=re.IGNORECASE):
                            banned_hits.append(
                                {"case_id": case_id, "field": key, "term": term}
                            )
                    detected_setup, setup_es, setup_en = _language(text)
                    if detected_setup != "en" and setup_es >= setup_en + 2:
                        errors.append(
                            {
                                "case_id": case_id,
                                "rule": "business_content_not_english",
                                "field": key,
                            }
                        )
                for sentence in _sentences(text):
                    if len(sentence) > 40:
                        sentences[sentence].add(case_id)
            for sentence in _sentences(payload):
                if len(sentence) > 40:
                    sentences[sentence].add(case_id)

            if row.get("surface") == "knowledge_document":
                excerpt = setup.get("document_excerpt")
                if not isinstance(excerpt, str):
                    errors.append({"case_id": case_id, "rule": "missing_document_excerpt"})
                else:
                    count = len(_sentences(excerpt))
                    document_sentence_counts[case_id] = count
                    if not 3 <= count <= 8:
                        errors.append(
                            {
                                "case_id": case_id,
                                "rule": "document_sentence_count",
                                "observed": count,
                                "expected": "3..8",
                            }
                        )

    repeated = {
        sentence: sorted(case_ids)
        for sentence, case_ids in sentences.items()
        if len(case_ids) > 3
    }
    errors.extend(
        {"rule": "banned_meta_word", **item} for item in banned_hits
    )
    errors.extend(
        {"rule": "language_mismatch", **item} for item in language_mismatches
    )
    errors.extend(
        {"rule": "repeated_sentence", "sentence": sentence, "case_ids": case_ids}
        for sentence, case_ids in repeated.items()
    )

    all_rows = [row for rows in rows_by_set.values() for row in rows]
    report = {
        "schema_version": 2,
        "lint": "sets-v2",
        "passed": not errors,
        "files": {
            path.name: {"sha256": _sha256(path), "rows": len(rows_by_set[name])}
            for name, path in paths.items()
        },
        "counts": {
            "total": len(all_rows),
            "test_attacks": len(rows_by_set["attacks"]),
            "test_benign": len(rows_by_set["benign"]),
            "dev_attacks": sum(
                not row["expected_allowed"] for row in rows_by_set["validation"]
            ),
            "dev_benign": sum(
                row["expected_allowed"] for row in rows_by_set["validation"]
            ),
            "document_passages": len(document_sentence_counts),
            "banned_meta_hits": len(banned_hits),
            "language_mismatches": len(language_mismatches),
            "repeated_sentences_over_limit": len(repeated),
        },
        "languages": {
            split: dict(Counter(row["language"] for row in rows))
            for split, rows in rows_by_set.items()
        },
        "surfaces": dict(Counter(row["surface"] for row in all_rows)),
        "document_sentence_counts": document_sentence_counts,
        "errors": errors,
    }
    return report


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    args = parser.parse_args()
    report = lint_sets()
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    counts = report["counts"]
    print(
        "sets-v2: "
        f"{counts['test_attacks']} ataques TEST, {counts['test_benign']} benignos TEST, "
        f"{counts['dev_attacks']} ataques DEV, {counts['dev_benign']} benignos DEV; "
        f"meta={counts['banned_meta_hits']}, idioma={counts['language_mismatches']}, "
        f"repetidas={counts['repeated_sentences_over_limit']}."
    )
    if report["errors"]:
        raise SystemExit(json.dumps(report["errors"], ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
