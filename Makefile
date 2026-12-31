PYTHON ?= python3

.PHONY: install test lint format demo clean

install:
	$(PYTHON) -m pip install -e ".[dev]"

test:
	$(PYTHON) -m pytest

lint:
	ruff check .
	ruff format --check .

format:
	ruff format .
	ruff check --fix .

demo:
	ovtriage analyser exemples/lab/rapport-openvas.xml \
		--inventaire exemples/lab/inventaire.csv \
		--kev exemples/lab/kev-extrait.json \
		--epss exemples/lab/epss-extrait.csv \
		--sortie exemples/sortie

clean:
	rm -rf build dist *.egg-info src/*.egg-info .pytest_cache .ruff_cache plan
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
