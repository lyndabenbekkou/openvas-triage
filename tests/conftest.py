from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
EXAMPLES = Path(__file__).parent.parent / "exemples" / "lab"


@pytest.fixture
def fixtures() -> Path:
    return FIXTURES


@pytest.fixture
def examples() -> Path:
    return EXAMPLES


@pytest.fixture(autouse=True)
def isolated_cache(tmp_path, monkeypatch):
    """Chaque test a son propre cache : aucun test ne doit lire ou écrire dans ~/.cache."""
    monkeypatch.setenv("OVTRIAGE_CACHE", str(tmp_path / "cache"))
