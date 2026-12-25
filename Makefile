.PHONY: test lint typecheck check reproduce

test:
	python -m pytest -q

lint:
	ruff check src tests scripts app.py

typecheck:
	mypy

check: lint typecheck test

reproduce:
	PYTHONPATH=src python scripts/reproduce.py
