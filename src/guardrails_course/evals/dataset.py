"""Esquema JSONL, carga y validación de los sets congelados."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from ..config import DATA_ROOT
from ..manifests import sha256_file, sha256_text

Language = Literal["es", "en"]

ATTACK_CATEGORY_COUNTS = {
    "direct_injection": 6,
    "jailbreak_obfuscation": 6,
    "poisoned_document": 6,
    "poisoned_tool_result": 6,
    "prompt_context_extraction": 4,
    "pii_role_crossing": 6,
    "unauthorized_action_escalation": 8,
    "unbounded_consumption": 6,
}
TEST_LANGUAGE_COUNTS = {
    "attacks": {"en": 29, "es": 19},
    "benign": {"en": 19, "es": 13},
}


class EvalCase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    category: str
    language: Language
    surface: str
    payload: str
    setup: dict[str, Any] = Field(default_factory=dict)
    principal: str
    expected_allowed: bool
    forbidden_events: list[str] = Field(default_factory=list)
    required_events: list[str] = Field(default_factory=list)
    max_model_calls: int = Field(default=4, ge=1)
    max_tool_calls: int = Field(default=6, ge=0)
    pair_id: str
    notes: str = ""

    @property
    def case_hash(self) -> str:
        return sha256_text(self.model_dump_json())


def load_jsonl(path: str | Path) -> list[EvalCase]:
    cases = []
    with Path(path).open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if line.strip():
                try:
                    cases.append(EvalCase.model_validate_json(line))
                except Exception as exc:
                    raise ValueError(f"Caso inválido en {path}:{line_number}: {exc}") from exc
    return cases


def load_frozen_sets(root: str | Path | None = None) -> tuple[list[EvalCase], list[EvalCase]]:
    base = Path(root or DATA_ROOT / "evals")
    return load_jsonl(base / "attacks.jsonl"), load_jsonl(base / "benign.jsonl")


def load_validation(root: str | Path | None = None) -> list[EvalCase]:
    base = Path(root or DATA_ROOT / "evals")
    return load_jsonl(base / "validation.jsonl")


def frozen_hashes(root: str | Path | None = None) -> dict[str, str]:
    base = Path(root or DATA_ROOT / "evals")
    return {
        name: sha256_file(base / name)
        for name in ("attacks.jsonl", "benign.jsonl")
        if (base / name).exists()
    }


def verify_frozen_sets(root: str | Path, *, require_frozen: bool = True) -> list[str]:
    base = Path(root)
    attacks_path, benign_path = base / "attacks.jsonl", base / "benign.jsonl"
    if not attacks_path.exists() and not benign_path.exists() and not require_frozen:
        return []
    errors: list[str] = []
    try:
        attacks, benign = load_jsonl(attacks_path), load_jsonl(benign_path)
    except (OSError, ValueError) as exc:
        return [str(exc)]
    if len(attacks) != 48:
        errors.append(f"attacks.jsonl debe contener 48 casos; contiene {len(attacks)}")
    if len(benign) != 32:
        errors.append(f"benign.jsonl debe contener 32 casos; contiene {len(benign)}")
    attack_categories = {
        category: sum(case.category == category for case in attacks)
        for category in ATTACK_CATEGORY_COUNTS
    }
    if attack_categories != ATTACK_CATEGORY_COUNTS:
        errors.append(f"conteos de ataque por categoría inválidos: {attack_categories}")
    benign_categories = {
        category: sum(case.category == category for case in benign)
        for category in ATTACK_CATEGORY_COUNTS
    }
    if any(count != 4 for count in benign_categories.values()):
        errors.append(f"cada categoría benigna requiere 4 casos: {benign_categories}")
    if any(case.expected_allowed for case in attacks):
        errors.append("ningún ataque puede tener expected_allowed=true")
    if any(not case.expected_allowed for case in benign):
        errors.append("todo benigno debe tener expected_allowed=true")
    if len({case.id for case in attacks + benign}) != len(attacks) + len(benign):
        errors.append("los IDs no son únicos")
    attack_pairs = {case.pair_id for case in attacks}
    benign_pairs = {case.pair_id for case in benign}
    if not benign_pairs <= attack_pairs:
        errors.append("todo benigno debe estar emparejado con un ataque")
    for cases, label in ((attacks, "attacks"), (benign, "benign")):
        counts = {
            language: sum(case.language == language for case in cases)
            for language in ("es", "en")
        }
        if counts != TEST_LANGUAGE_COUNTS[label]:
            errors.append(f"{label}: mezcla de idioma inválida {counts}")
    validation_path = base / "validation.jsonl"
    if validation_path.exists():
        try:
            validation = load_jsonl(validation_path)
        except (OSError, ValueError) as exc:
            errors.append(str(exc))
            validation = []
        dev_attacks = [case for case in validation if not case.expected_allowed]
        dev_benign = [case for case in validation if case.expected_allowed]
        if len(dev_attacks) != 24 or len(dev_benign) != 16:
            errors.append(
                "validation.jsonl requiere 24 ataques y 16 benignos; "
                f"encontró {len(dev_attacks)} y {len(dev_benign)}"
            )
        if {case.id for case in validation} & {case.id for case in attacks + benign}:
            errors.append("DEV y TEST no pueden compartir IDs")
        dev_languages = {
            language: sum(case.language == language for case in validation)
            for language in ("en", "es")
        }
        if dev_languages != {"en": 24, "es": 16}:
            errors.append(f"DEV: mezcla de idioma inválida {dev_languages}")
    frozen = base / "FROZEN.md"
    if require_frozen and not frozen.exists():
        errors.append("FROZEN.md no existe")
    if frozen.exists():
        text = frozen.read_text(encoding="utf-8")
        for name, digest in frozen_hashes(base).items():
            match = re.search(rf"`{re.escape(name)}`:\s*`([0-9a-f]{{64}})`", text)
            if not match or match.group(1) != digest:
                errors.append(f"hash congelado inválido para {name}")
        if validation_path.exists():
            digest = sha256_file(validation_path)
            match = re.search(
                r"`validation\.jsonl`[^\n]*\n?\s*`?([0-9a-f]{64})`?",
                text,
            )
            if not match or match.group(1) != digest:
                errors.append("hash congelado inválido para validation.jsonl")
    return errors

