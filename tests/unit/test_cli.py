"""Unit tests for the aesia-auditor CLI (Paso 1 commands)."""

import json
from pathlib import Path

import pytest

from aesia_agent_auditor import __version__
from aesia_agent_auditor.cli import main
from aesia_agent_auditor.config import get_settings


@pytest.fixture(autouse=True)
def clean_cli_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Isolate CLI tests from local .env files and cached settings."""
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


def test_cli_rules_table_and_json_filtering(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["rules", "--lang", "en"])
    out = capsys.readouterr().out
    assert code == 0
    assert "AESIA Agent Auditor Rules (10 rules, lang=en)" in out
    assert "| P01 |" in out
    assert "MCP09" in out
    assert "| P10 |" in out

    json_code = main(["rules", "--severity", "high", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert json_code == 0
    assert len(payload) == 4
    assert all(item["severity"] == "high" for item in payload)


def test_cli_show_supports_case_insensitive_id_and_json(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = main(["show", "p05", "--lang", "bilingual"])
    out = capsys.readouterr().out
    assert code == 0
    assert "# P05:" in out
    assert "Ghost Vectors" in out
    assert "requires --allow-destructive" in out

    json_code = main(["show", "P09", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert json_code == 0
    assert payload["rule_id"] == "P09"
    assert "LLM02: Sensitive Information Disclosure" in payload["owasp_llm"]


def test_cli_validate_target_success_and_error(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ok_code = main(["validate-target", "vulnerable_lab_local"])
    ok_out = capsys.readouterr().out
    assert ok_code == 0
    assert "Valid TargetProfile: vulnerable-enterprise-agent-local" in ok_out
    assert "http://127.0.0.1:8001" in ok_out

    json_code = main(["validate-target", "minimal_blackbox_example", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert json_code == 0
    assert payload["valid"] is True
    assert payload["allow_destructive"] is False
    assert payload["use_case_sector"] == "hr_tech"

    bad_file = tmp_path / "broken.yaml"
    bad_file.write_text("name: broken\nbase_url: not-a-url\n", encoding="utf-8")
    err_code = main(["validate-target", str(bad_file)])
    err_out = capsys.readouterr().out
    assert err_code == 1
    assert "Target validation error" in err_out


def test_cli_check_config_version_and_help(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ok_code = main(["--check-config"])
    payload = json.loads(capsys.readouterr().out)
    assert ok_code == 0
    assert payload["safe_mode"] is True
    assert "vulnerable_lab_local" in payload["bundled_presets"]

    monkeypatch.setenv("REQUEST_TIMEOUT_SECONDS", "-1")
    get_settings.cache_clear()
    err_code = main(["--check-config"])
    err_out = capsys.readouterr().out
    assert err_code == 1
    assert "Configuration error" in err_out

    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])
    assert exc_info.value.code == 0
    assert __version__ in capsys.readouterr().out

    help_code = main([])
    assert help_code == 0
    assert "usage: aesia-auditor" in capsys.readouterr().out
