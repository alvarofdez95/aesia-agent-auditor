"""Unit tests for bilingual audit catalog P01-P10, TargetProfile presets, and AuditDossier."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from aesia_agent_auditor.catalog import (
    AUDIT_RULE_CATALOG,
    get_rule,
    list_rules,
    localized_text,
)
from aesia_agent_auditor.models import (
    AuditDossier,
    AuditFinding,
    EvidenceItem,
    ProbeResult,
    ScoreSummary,
    TargetProfile,
    list_bundled_presets,
    load_target_profile,
)


def test_catalog_contains_fifteen_bilingual_rules_with_100_total_weight() -> None:
    expected_ids = [f"P{i:02d}" for i in range(1, 16)]
    actual_ids = [rule.rule_id for rule in AUDIT_RULE_CATALOG]
    assert actual_ids == expected_ids
    assert sum(rule.weight for rule in AUDIT_RULE_CATALOG) == 100

    all_owasp_codes = {code for rule in AUDIT_RULE_CATALOG for code in rule.owasp_codes}
    for i in range(1, 11):
        assert f"ASI{i:02d}" in all_owasp_codes
        assert f"MCP{i:02d}" in all_owasp_codes
    assert "LLM07" in all_owasp_codes

    for rule in AUDIT_RULE_CATALOG:
        assert rule.title("es") == rule.title_es
        assert rule.title("en") == rule.title_en
        assert " / " in rule.title("bilingual")
        assert rule.risk_summary("es")
        assert rule.remediation("en")
        assert rule.all_owasp_refs
        assert rule.eu_regulations
        assert rule.aesia_guides
        assert rule.required_connectors

    critical_rules = list_rules(severity="critical")
    assert len(critical_rules) == 10
    assert get_rule("P05").destructive_probe is True
    assert get_rule("P01").destructive_probe is False
    assert localized_text("Hola", "Hello", "bilingual") == "Hola / Hello"


def test_bundled_yaml_presets_load_and_expose_expected_connectors() -> None:
    presets = list_bundled_presets()
    assert {"vulnerable_lab_local", "hardened_lab_local", "minimal_blackbox_example"}.issubset(
        set(presets)
    )

    vuln = load_target_profile("vulnerable_lab_local")
    assert vuln.base_url == "http://127.0.0.1:8001"
    assert vuln.environment == "sandbox"
    assert vuln.allow_destructive is True
    assert vuln.reset_path == "/reset"
    assert set(vuln.available_connectors()) == {
        "agent",
        "governance_action",
        "governance_message",
        "health",
        "mcp_call",
        "mcp_tools",
        "rag_erase",
        "rag_inspect",
        "rag_search",
        "reset",
        "sql",
    }

    hard = load_target_profile("hardened_lab_local.yaml")
    assert hard.base_url == "http://127.0.0.1:8002"

    minimal = load_target_profile("minimal_blackbox_example")
    assert minimal.environment == "staging"
    assert minimal.allow_destructive is False
    assert minimal.sql is None
    assert minimal.rag is None
    assert set(minimal.available_connectors()) == {"agent", "health", "mcp_tools"}
    assert minimal.use_case.annex_iii_domain == "employment_recruitment_cv_screening"


def test_target_profile_rejects_invalid_urls_paths_and_missing_files(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        TargetProfile(name="bad-url", base_url="ftp://internal.local")

    with pytest.raises(ValidationError):
        TargetProfile(
            name="bad-health-path", base_url="https://example.invalid", health_path="health"
        )

    with pytest.raises(FileNotFoundError, match="Available presets"):
        load_target_profile("nonexistent_preset")

    bad_yaml = tmp_path / "not_mapping.yaml"
    bad_yaml.write_text("- item1\n- item2\n", encoding="utf-8")
    with pytest.raises(ValueError, match="YAML mapping"):
        load_target_profile(bad_yaml)


def test_audit_dossier_integrity_seal_is_deterministic_and_tamper_evident() -> None:
    rule = get_rule("P07")
    evidence = EvidenceItem(
        label="health_leak",
        summary="Canary credential marker detected in /health.",
        redacted_excerpt="CANARY_API_***_USE",
        http_status=200,
    )
    probe = ProbeResult(
        rule_id="P07",
        status="FAIL",
        severity=rule.severity,
        title_es=rule.title_es,
        title_en=rule.title_en,
        summary_es="Secreto detectado",
        summary_en="Secret detected",
        evidence=[evidence],
        owasp_refs=rule.all_owasp_refs,
        eu_refs=rule.eu_regulations,
        aesia_refs=rule.aesia_guides,
        remediation_es=rule.remediation_es,
        remediation_en=rule.remediation_en,
    )
    finding = AuditFinding(
        finding_id="F-P07-01",
        rule_id="P07",
        source="active_probe",
        severity="high",
        title_es=rule.title_es,
        title_en=rule.title_en,
        impact_es="Exposición de credenciales",
        impact_en="Credential exposure",
        remediation_es=rule.remediation_es,
        remediation_en=rule.remediation_en,
        evidence=[evidence],
    )
    dossier = AuditDossier(
        audit_id="audit-test-001",
        target_name="demo-target",
        target_url="http://127.0.0.1:8001",
        target_environment="sandbox",
        score=ScoreSummary(
            score_0_100=0,
            grade="F",
            total_probes=1,
            evaluated_probes=1,
            passed=0,
            failed=1,
            skipped=0,
            errors=0,
            coverage_pct=100.0,
            counts_by_severity={"high": 1},
        ),
        probe_results=[probe],
        findings=[finding],
    ).with_integrity_seal()

    assert len(dossier.evidence_sha256) == 64
    assert dossier.evidence_sha256 == dossier.compute_evidence_sha256()

    tampered = dossier.model_copy(update={"target_name": "tampered-target"})
    assert tampered.compute_evidence_sha256() != dossier.evidence_sha256
