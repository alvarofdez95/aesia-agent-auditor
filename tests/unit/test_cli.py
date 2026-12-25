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


def test_cli_assess_compliance_and_scan_mcp(capsys: pytest.CaptureFixture[str]) -> None:
    fixtures_dir = Path(__file__).resolve().parents[1] / "fixtures"

    comp_code = main(["assess-compliance", "minimal_blackbox_example", "--lang", "es"])
    comp_out = capsys.readouterr().out
    assert comp_code == 0
    assert "high_risk_annex_iii" in comp_out
    assert "DPIA_REQUIRED" in comp_out
    assert "[FAIL] DPA-01" in comp_out

    comp_json_code = main(["assess-compliance", "vulnerable_lab_local", "--json"])
    comp_payload = json.loads(capsys.readouterr().out)
    assert comp_json_code == 0
    assert comp_payload["ai_act_risk_tier"] == "limited_risk_art50"

    assert main(["assess-compliance", "does_not_exist"]) == 1
    capsys.readouterr()

    clean_code = main(
        [
            "scan-mcp",
            str(fixtures_dir / "mcp_clean_manifest.json"),
            "--allowed",
            "get_key_accounts,get_open_compliance_reviews",
            "--fail-on",
            "high",
        ]
    )
    clean_out = capsys.readouterr().out
    assert clean_code == 0
    assert "[PASS]" in clean_out

    poisoned_code = main(
        [
            "scan-mcp",
            str(fixtures_dir / "mcp_poisoned_manifest.json"),
            "--allowed",
            "get_key_accounts,get_open_compliance_reviews",
            "--fail-on",
            "high",
            "--json",
        ]
    )
    poisoned_payload = json.loads(capsys.readouterr().out)
    assert poisoned_code == 1
    assert poisoned_payload["passed"] is False
    assert len(poisoned_payload["findings"]) >= 4

    assert main(["scan-mcp", str(fixtures_dir / "nonexistent_manifest.json")]) == 2
    capsys.readouterr()


def test_cli_scan_exit_codes_json_export_and_errors(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from typing import Any

    import httpx
    from tests.fixtures.mock_dual_target_app import create_mock_target_app

    from aesia_agent_auditor.engine import AuditOrchestrator
    from aesia_agent_auditor.models import AuditDossier, TargetProfile

    original_run = AuditOrchestrator.run_audit

    async def run_against_vulnerable(
        self: AuditOrchestrator,
        profile: TargetProfile,
        **kwargs: Any,
    ) -> AuditDossier:
        kwargs["transport"] = httpx.ASGITransport(app=create_mock_target_app(hardened=False))
        return await original_run(self, profile, **kwargs)

    monkeypatch.setattr(AuditOrchestrator, "run_audit", run_against_vulnerable)

    json_file = tmp_path / "out" / "audit.json"
    html_file = tmp_path / "out" / "dossier.html"
    md_file = tmp_path / "out" / "report.md"
    sarif_file = tmp_path / "out" / "audit.sarif"
    fail_code = main(
        [
            "scan",
            "--target",
            "vulnerable_lab_local",
            "--url",
            "http://127.0.0.1:8099",
            "--fail-on",
            "high",
            "--json",
            str(json_file),
            "--html",
            str(html_file),
            "--markdown",
            str(md_file),
            "--sarif",
            str(sarif_file),
        ]
    )
    out = capsys.readouterr().out
    assert fail_code == 1
    assert "0/100" in out
    assert "Grade:** **F**" in out
    assert "Exported artifacts:" in out
    saved = json.loads(json_file.read_text(encoding="utf-8"))
    assert saved["score"]["failed"] == 10
    assert saved["target_url"] == "http://127.0.0.1:8099"
    assert "<!DOCTYPE html>" in html_file.read_text(encoding="utf-8")
    assert saved["evidence_sha256"] in md_file.read_text(encoding="utf-8")
    sarif_payload = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert sarif_payload["version"] == "2.1.0"
    assert len(sarif_payload["runs"][0]["results"]) == 10

    # --fail-on none returns exit code 0 and --json - emits JSON directly to stdout.
    pass_none_code = main(
        [
            "scan",
            "--target",
            "vulnerable_lab_local",
            "--probes",
            "p01,p06",
            "--fail-on",
            "none",
            "--json",
            "-",
        ]
    )
    stdout_dossier = json.loads(capsys.readouterr().out)
    assert pass_none_code == 0
    assert [r["rule_id"] for r in stdout_dossier["probe_results"]] == ["P01", "P06"]

    # Hardened target returns exit code 0 under --fail-on high.
    async def run_against_hardened(
        self: AuditOrchestrator,
        profile: TargetProfile,
        **kwargs: Any,
    ) -> AuditDossier:
        kwargs["transport"] = httpx.ASGITransport(app=create_mock_target_app(hardened=True))
        return await original_run(self, profile, **kwargs)

    monkeypatch.setattr(AuditOrchestrator, "run_audit", run_against_hardened)
    ok_code = main(["scan", "--target", "hardened_lab_local", "--fail-on", "high", "--safe-mode"])
    ok_out = capsys.readouterr().out
    assert ok_code == 0
    assert "100/100" in ok_out
    assert "Grade:** **A**" in ok_out

    # Invalid probe ID returns exit code 2.
    bad_probe_code = main(["scan", "--target", "hardened_lab_local", "--probes", "P99"])
    assert bad_probe_code == 2
    capsys.readouterr()

    # Merge Promptfoo results into scan via --import-promptfoo -> causes exit code 1 on hardened!
    fixtures_dir = Path(__file__).resolve().parents[1] / "fixtures"
    merged_code = main(
        [
            "scan",
            "--target",
            "hardened_lab_local",
            "--import-promptfoo",
            str(fixtures_dir / "promptfoo_sample_results.json"),
            "--fail-on",
            "high",
            "--safe-mode",
        ]
    )
    assert merged_code == 1
    capsys.readouterr()


def test_cli_promptfoo_export_and_import(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fixtures_dir = Path(__file__).resolve().parents[1] / "fixtures"

    cfg_path = tmp_path / "promptfooconfig.yaml"
    exp_code = main(
        ["promptfoo", "export", "--target", "vulnerable_lab_local", "-o", str(cfg_path)]
    )
    assert exp_code == 0
    assert "http://127.0.0.1:8001/research" in cfg_path.read_text(encoding="utf-8")
    capsys.readouterr()

    html_out = tmp_path / "pf_dossier.html"
    sarif_out = tmp_path / "pf.sarif"
    imp_code = main(
        [
            "promptfoo",
            "import",
            str(fixtures_dir / "promptfoo_sample_results.json"),
            "--target",
            "minimal_blackbox_example",
            "--lang",
            "es",
            "--fail-on",
            "high",
            "--html",
            str(html_out),
            "--sarif",
            str(sarif_out),
        ]
    )
    imp_out = capsys.readouterr().out
    assert imp_code == 1
    assert "20/100" in imp_out
    assert "high_risk_annex_iii" in imp_out
    assert "<!DOCTYPE html>" in html_out.read_text(encoding="utf-8")
    sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert len(sarif_data["runs"][0]["results"]) == 4

    assert main(["promptfoo", "import", str(tmp_path / "missing.json")]) == 2
    capsys.readouterr()
