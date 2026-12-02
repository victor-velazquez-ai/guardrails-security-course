.PHONY: check

# uv viene del PATH. COURSE_UV y COURSE_PYTHON son anulaciones opcionales.
UV := $(or $(COURSE_UV),uv)
ifneq ($(COURSE_PYTHON),)
export UV_PYTHON := $(COURSE_PYTHON)
endif

check:
	$(UV) sync --frozen
	$(UV) run --frozen ruff check .
	$(UV) run --frozen pytest -m "not live and not heavy"
	$(UV) run --frozen python scripts/check_repeated_sentences.py
	$(UV) run --frozen python scripts/lint_sets.py
	$(UV) run --frozen python scripts/validate_artifacts.py
