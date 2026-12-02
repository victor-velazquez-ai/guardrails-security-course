"""Valida sets congelados y manifests sin red ni proveedor."""

from __future__ import annotations

from pathlib import Path

from guardrails_course.evals.dataset import verify_frozen_sets
from guardrails_course.manifests import verify_file_manifest

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    errors = verify_frozen_sets(ROOT / "data" / "evals", require_frozen=False)
    for manifest in sorted((ROOT / "artifacts" / "captures").glob("*/manifest.json")):
        errors.extend(
            f"{manifest.parent.name}: {item}"
            for item in verify_file_manifest(manifest.parent)
        )
    if errors:
        raise SystemExit("\n".join(errors))
    print("Artifacts y hashes válidos.")


if __name__ == "__main__":
    main()

