.PHONY: check

check:
	uv sync --frozen
	uv run --frozen ruff check .
	uv run --frozen pytest -m "not live and not heavy"
	uv run --frozen python scripts/check_repeated_sentences.py
	uv run --frozen python scripts/lint_sets.py
	uv run --frozen python scripts/validate_artifacts.py

