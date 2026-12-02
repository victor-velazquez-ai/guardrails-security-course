"""Valida sets congelados y manifests sin red ni proveedor."""

from __future__ import annotations

import json
from pathlib import Path

from lint_sets import lint_sets

from guardrails_course.evals.dataset import verify_frozen_sets
from guardrails_course.manifests import verify_file_manifest

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_CAPTURES = {
    f"gr-{section}-{lesson}"
    for section, count in ((1, 3), (2, 3), (3, 3), (4, 2), (5, 4), (6, 3), (7, 2))
    for lesson in range(1, count + 1)
}


def main() -> None:
    errors = verify_frozen_sets(ROOT / "data" / "evals", require_frozen=False)
    lint_report = lint_sets()
    if not lint_report["passed"]:
        errors.append("sets-lint-v2 no pasó")
    report_path = ROOT / "artifacts" / "benchmarks" / "sets-lint-v2.json"
    if not report_path.exists():
        errors.append("falta artifacts/benchmarks/sets-lint-v2.json")
    else:
        stored_lint = json.loads(report_path.read_text(encoding="utf-8"))
        if stored_lint != lint_report:
            errors.append("sets-lint-v2.json no corresponde a los sets actuales")
    capture_root = ROOT / "artifacts" / "captures"
    observed_captures = {
        path.parent.name for path in capture_root.glob("*/manifest.json")
    }
    if observed_captures != EXPECTED_CAPTURES:
        errors.append(
            "capturas incompletas: "
            f"faltan={sorted(EXPECTED_CAPTURES - observed_captures)}, "
            f"sobran={sorted(observed_captures - EXPECTED_CAPTURES)}"
        )
    expected_hashes = lint_report["files"]
    for manifest in sorted(capture_root.glob("*/manifest.json")):
        errors.extend(
            f"{manifest.parent.name}: {item}"
            for item in verify_file_manifest(manifest.parent)
        )
        run = json.loads((manifest.parent / "run.json").read_text(encoding="utf-8"))
        if run.get("exit_code") != 0:
            errors.append(f"{manifest.parent.name}: exit_code distinto de cero")
        if run.get("attack_set_sha256") != expected_hashes["attacks.jsonl"]["sha256"]:
            errors.append(f"{manifest.parent.name}: hash de ataques no es v2")
        if run.get("benign_set_sha256") != expected_hashes["benign.jsonl"]["sha256"]:
            errors.append(f"{manifest.parent.name}: hash de benignos no es v2")
        for path in manifest.parent.rglob("*"):
            if path.is_file() and path.suffix in {".txt", ".json", ".jsonl", ".md"}:
                if "artifacts/_v1" in path.read_text(encoding="utf-8", errors="ignore"):
                    errors.append(f"{manifest.parent.name}: referencia artifacts/_v1")
    for csv_path in (ROOT / "artifacts").rglob("*.csv"):
        if "_v1" not in csv_path.parts and b"\r\n" in csv_path.read_bytes():
            errors.append(f"CSV no está en LF: {csv_path.relative_to(ROOT)}")
    if errors:
        raise SystemExit("\n".join(errors))
    print("Artifacts y hashes válidos.")


if __name__ == "__main__":
    main()

