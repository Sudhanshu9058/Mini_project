import pytest

from app import config


@pytest.fixture(autouse=True)
def _isolated_files(tmp_path, monkeypatch):
    """Tests never touch the real Gemini cache or scan history."""
    monkeypatch.setattr(config, "CACHE_FILE", tmp_path / "gemini_cache.json")
    monkeypatch.setattr(config, "HISTORY_FILE", tmp_path / "history.json", raising=False)
