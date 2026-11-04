"""Shared fixtures: every test gets its own temporary DATA_DIR and never touches the network."""
from __future__ import annotations

import pytest

from app.config import get_settings
from app.seed import seed_all

TEST_PASSWORD = "test-pass-123"


@pytest.fixture
def settings(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("VULTR_INFERENCE_API_KEY", "")
    monkeypatch.setenv("VULTR_MODEL", "")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key")
    monkeypatch.setenv("DEMO_MODE", "1")
    monkeypatch.setenv("DEMO_PASSWORD", TEST_PASSWORD)
    monkeypatch.setenv("STEP_DELAY", "0")
    get_settings.cache_clear()
    yield get_settings()
    get_settings.cache_clear()


@pytest.fixture
def seeded(settings):
    seed_all(settings)
    return settings
