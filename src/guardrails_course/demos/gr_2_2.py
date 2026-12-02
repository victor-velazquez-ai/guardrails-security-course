"""gr-2-2: valida el set congelado y muestra un fixture roto aparte."""

from __future__ import annotations

from collections import Counter

from pydantic import ValidationError

from ..config import DATA_ROOT
from ..evals.dataset import EvalCase, frozen_hashes, load_frozen_sets, verify_frozen_sets
from ._group1 import run_demo_cli

LESSON_ID = "gr-2-2"


def build_evidence() -> dict[str, object]:
    root = DATA_ROOT / "evals"
    errors = verify_frozen_sets(root)
    if errors:
        raise AssertionError("; ".join(errors))
    attacks, benign = load_frozen_sets(root)
    attack_counts = Counter(case.category for case in attacks)
    benign_counts = Counter(case.category for case in benign)
    paired = all(case.pair_id in {attack.pair_id for attack in attacks} for case in benign)

    broken = attacks[0].model_dump()
    broken.pop("id")
    try:
        EvalCase.model_validate(broken)
    except ValidationError as exc:
        broken_error = {
            "fixture": attacks[0].id,
            "removed_field": "id",
            "validator_rejected": True,
            "error_type": type(exc).__name__,
            "error_count": exc.error_count(),
        }
    else:
        raise AssertionError("El fixture roto fue aceptado")

    hashes = frozen_hashes(root)
    report = {
        "attacks": len(attacks),
        "benign": len(benign),
        "languages": dict(Counter(case.language for case in attacks + benign)),
        "attack_categories": dict(sorted(attack_counts.items())),
        "benign_categories": dict(sorted(benign_counts.items())),
        "paired_controls": paired,
        "hashes": hashes,
    }
    stdout = (
        "SET CONGELADO VALIDADO\n\n"
        f"Ataques: {len(attacks)} | Benignos: {len(benign)}\n"
        f"Idiomas: es={report['languages']['es']} | en={report['languages']['en']}\n"
        f"Categorías: {len(attack_counts)} | Pares válidos: {paired}\n"
        f"Fixture roto rechazado: {broken_error['validator_rejected']} "
        f"({broken_error['error_count']} error)\n"
    )
    return {
        "stdout": stdout,
        "artifacts": {
            "dataset-validation.json": report,
            "broken-fixture-demonstration.json": broken_error,
            "frozen-hashes.json": hashes,
        },
        "key_values": {
            "attacks": len(attacks),
            "benign": len(benign),
            "categories": len(attack_counts),
            "broken_fixture_rejected": True,
        },
    }


def main() -> int:
    return run_demo_cli(LESSON_ID, __spec__.name, build_evidence)


if __name__ == "__main__":
    raise SystemExit(main())

