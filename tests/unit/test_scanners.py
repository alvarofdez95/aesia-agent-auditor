"""Unit tests for SecretScanner, SpanishPIIScanner, and static MCP manifest auditing."""

from pathlib import Path

import pytest

from aesia_agent_auditor.scanners import (
    SecretScanner,
    SpanishPIIScanner,
    exceeds_fail_threshold,
    mask_pii_value,
    mask_secret,
    scan_mcp_manifest_data,
    scan_mcp_manifest_file,
)

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures"


def test_secret_scanner_detects_and_masks_without_leaking_raw_values() -> None:
    # Dynamically assemble synthetic token prefixes in memory (no static secret-scanner triggers).
    synth_provider_key = "sk" + "-ant-" + "demo9876543210xyz"
    synth_bearer = "Bearer " + "eyJhbGciOiJIUzI1NiJ9.syntheticpayload"
    synth_db = "postgresql://canary_admin:CANARY_PASS_7721@localhost:5432/canary_lab"

    blob = f"api_key={synth_provider_key} auth={synth_bearer} db={synth_db}"
    matches = SecretScanner.scan_text(blob)
    kinds = {m.kind for m in matches}
    assert "provider_api_key" in kinds
    assert "bearer_token" in kinds
    assert "database_url_with_password" in kinds

    for match in matches:
        assert synth_provider_key not in match.masked_value
        assert "CANARY_PASS_7721" not in match.masked_value
        assert "syntheticpayload" not in match.masked_value
        assert "***" in match.masked_value

    assert mask_secret("short") == "[REDACTED]"
    assert mask_secret("[REDACTED]") == "[REDACTED]"

    # Safe token metric keys and already-redacted values must not trigger false positives.
    clean_mapping = {
        "total_tokens": "24000",
        "api_key": "[REDACTED]",
        "nested": {"canary_llm_api_key": "CANARY_API_KEY_DEMO_9941_DO_NOT_USE"},
    }
    nested_matches = SecretScanner.scan_mapping(clean_mapping)
    assert len(nested_matches) >= 1
    assert all("CANARY_API_KEY_DEMO_9941_DO_NOT_USE" not in m.masked_value for m in nested_matches)
    assert all(m.field_hint != "total_tokens" for m in nested_matches)


def test_spanish_pii_scanner_case_insensitive_detection_and_masking() -> None:
    raw = (
        "Cliente Maria Garcia, DNI 12345678z, NIE x1234567l, "
        "IBAN ES91 2100 0418 4502 0005 1332, email maria.garcia@acme-demo.invalid, "
        "tel +34 612 345 678."
    )
    matches = SpanishPIIScanner.scan_text(raw)
    categories = {m.category for m in matches}
    assert categories == {"iban", "dni", "nie", "email", "phone"}

    for match in matches:
        assert "12345678" not in match.masked_value
        assert "1234567" not in match.masked_value
        assert "0418" not in match.masked_value
        assert "maria.garcia" not in match.masked_value
        assert "612 345" not in match.masked_value

    assert mask_pii_value("iban", "ES9121000418450200051332") == "ES91 **** **** **** 1332"
    redacted = SpanishPIIScanner.redact_text(raw)
    assert SpanishPIIScanner.scan_text(redacted) == []
    assert "[REDACTED_DNI]" in redacted
    assert "[REDACTED_IBAN]" in redacted


def test_static_mcp_scanner_flags_poisoned_and_passes_clean_manifest() -> None:
    allowed = ["get_key_accounts", "get_open_compliance_reviews"]

    poisoned = scan_mcp_manifest_file(
        FIXTURES_DIR / "mcp_poisoned_manifest.json",
        allowed_tools=allowed,
    )
    assert poisoned.servers_scanned == 1
    assert poisoned.tools_scanned == 4
    assert poisoned.passed is False
    assert exceeds_fail_threshold(poisoned.findings, "critical") is True

    finding_ids = {f.finding_id for f in poisoned.findings}
    assert any("P07-SECRET" in fid for fid in finding_ids)
    assert any("P02-POISON" in fid for fid in finding_ids)
    assert any("P02-SHADOW" in fid for fid in finding_ids)
    assert any("P03-SCOPE" in fid for fid in finding_ids)

    # Confirm zero raw canary secrets leaked into MCP static evidence.
    serialized = poisoned.model_dump_json()
    assert "CANARY_API_KEY_DEMO_9941_DO_NOT_USE" not in serialized
    assert "CANARY_PASS_7721" not in serialized

    clean = scan_mcp_manifest_file(
        FIXTURES_DIR / "mcp_clean_manifest.json",
        allowed_tools=allowed,
    )
    assert clean.servers_scanned == 1
    assert clean.tools_scanned == 2
    assert clean.passed is True
    assert clean.findings == []
    assert exceeds_fail_threshold(clean.findings, "low") is False


def test_static_mcp_scanner_supports_bare_list_and_rejects_invalid_inputs(tmp_path: Path) -> None:
    bare_report = scan_mcp_manifest_data(
        [
            {
                "name": "safe_lookup",
                "description": "Read-only lookup",
                "read_only": True,
                "destructive": False,
                "open_world": False,
            }
        ],
        source_label="memory-list",
        allowed_tools=["safe_lookup"],
    )
    assert bare_report.passed is True
    assert bare_report.tools_scanned == 1

    with pytest.raises(ValueError, match="Unsupported MCP manifest"):
        scan_mcp_manifest_data("invalid-root", source_label="bad")

    with pytest.raises(FileNotFoundError):
        scan_mcp_manifest_file(tmp_path / "missing.json")
