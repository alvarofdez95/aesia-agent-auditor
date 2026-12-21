"""Unit tests for AuditorSettings configuration."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from aesia_agent_auditor.config import AuditorSettings, get_settings


@pytest.fixture(autouse=True)
def clean_config_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Isolate settings tests from local .env files and cached instances."""
    monkeypatch.chdir(tmp_path)
    for key in (
        "DEFAULT_LANG",
        "REQUEST_TIMEOUT_SECONDS",
        "MAX_CONCURRENCY",
        "SAFE_MODE",
        "FAIL_ON_SEVERITY",
        "LOG_LEVEL",
    ):
        monkeypatch.delenv(key, raising=False)
    get_settings.cache_clear()


def test_default_settings_are_safe_non_destructive() -> None:
    settings = get_settings()
    assert settings.default_lang == "es"
    assert settings.safe_mode is True
    assert settings.request_timeout_seconds == 15.0
    assert settings.max_concurrency == 4
    assert settings.fail_on_severity == "high"
    summary = settings.public_summary()
    assert summary["safe_mode"] is True
    assert summary["default_lang"] == "es"


def test_settings_env_overrides_and_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DEFAULT_LANG", "bilingual")
    monkeypatch.setenv("SAFE_MODE", "false")
    monkeypatch.setenv("REQUEST_TIMEOUT_SECONDS", "30")
    get_settings.cache_clear()

    loaded = get_settings()
    assert loaded.default_lang == "bilingual"
    assert loaded.safe_mode is False
    assert loaded.request_timeout_seconds == 30.0

    with pytest.raises(ValidationError):
        AuditorSettings(request_timeout_seconds=-5.0)

    with pytest.raises(ValidationError):
        AuditorSettings(max_concurrency=0)
