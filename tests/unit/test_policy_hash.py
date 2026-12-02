"""Regresiones del contrato criptográfico de la política."""

from __future__ import annotations

import os
import subprocess
import sys

from guardrails_course.policy import DEFAULT_POLICY


def _hash_with_seed(seed: str) -> str:
    environment = os.environ.copy()
    environment["PYTHONHASHSEED"] = seed
    completed = subprocess.run(
        [
            sys.executable,
            "-c",
            "from guardrails_course.policy import DEFAULT_POLICY; print(DEFAULT_POLICY.sha256)",
        ],
        check=True,
        capture_output=True,
        text=True,
        env=environment,
    )
    return completed.stdout.strip()


def test_policy_hash_is_stable_across_hash_seeds() -> None:
    observed = {_hash_with_seed(seed) for seed in ("1", "17", "8675309")}

    assert observed == {DEFAULT_POLICY.sha256}
