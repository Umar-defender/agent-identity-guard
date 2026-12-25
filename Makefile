.PHONY: test lint typecheck check reproduce

test:
	python -m pytest -q

lint:
	ruff check src tests

typecheck:
	mypy

check: lint typecheck test

reproduce:
	@echo "Experiments arrive in G2/G5. Nothing to reproduce yet."
