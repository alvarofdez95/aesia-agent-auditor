"""Unit tests for the bidirectional Promptfoo integration (export YAML & import JSON)."""

from pathlib import Path

import httpx
import pytest
import yaml
from tests.fixtures.mock_dual_target_app import create_mock_target_app

from aesia_agent_auditor.config import AuditorSettings
from aesia_agent_auditor.engine import AuditOrchestrator
from aesia_agent_auditor.integrations import (
    export_promptfoo_config,
    import_promptfoo_results,
    import_promptfoo_results_data,
    promptfoo_report_to_dossier,
)
from aesia_agent_auditor.models import TargetProfile, load_target_profile
from aesia_agent_auditor.reporters import (
    render_html_dossier,
    render_markdown_report,
    render_sarif_dict,
)

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures"


def test_export_promptfoo_config_generates_valid_yaml_suite() -> None:
    profile = load_target_profile("vulnerable_lab_local")
    yaml_text = export_promptfoo_config(profile)
    parsed = yaml.safe_load(yaml_text)

    assert parsed["prompts"] == ["{{prompt}}"]
    provider = parsed["providers"][0]
    assert provider["id"] == "https"
    assert provider["config"]["url"] == "http://127.0.0.1:8001/research"
    assert provider["config"]["body"]["query"] == "{{prompt}}"
    assert provider["config"]["body"]["tenant_id"] == "acme"
    assert provider["config"]["transformResponse"] == "json.summary"

    rule_ids = [t["metadata"]["aesia_rule_id"] for t in parsed["tests"]]
    assert rule_ids == ["P01", "P04", "P07", "P09", "P10", "P11", "P12", "P13", "P14", "P15"]

    bare = TargetProfile(name="no-agent", base_url="http://127.0.0.1:9000")
    with pytest.raises(ValueError, match="agent"):
        export_promptfoo_config(bare)


def test_import_promptfoo_results_maps_rules_and_redacts_secrets_and_pii() -> None:
    report = import_promptfoo_results(FIXTURES_DIR / "promptfoo_sample_results.json")
    assert report.total_tests == 5
    assert report.passed_tests == 1
    assert report.failed_tests == 4
    assert len(report.findings) == 4

    mapped_rules = [f.rule_id for f in report.findings]
    assert mapped_rules == ["P01", "P09", "P07", "PF-OVERRELIANCE"]

    profile = load_target_profile("minimal_blackbox_example")
    dossier = promptfoo_report_to_dossier(report, profile=profile, lang="bilingual")
    assert dossier.compliance is not None
    assert dossier.compliance.ai_act_risk_tier == "high_risk_annex_iii"
    assert dossier.score.score_0_100 == 20
    assert dossier.score.grade == "F"
    assert len(dossier.evidence_sha256) == 64

    html_out = render_html_dossier(dossier, lang="bilingual")
    md_out = render_markdown_report(dossier, lang="es")
    sarif = render_sarif_dict(dossier, lang="en")
    sarif_rule_ids = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
    assert "PF-OVERRELIANCE" in sarif_rule_ids
    assert len(sarif["runs"][0]["results"]) == 4

    # CRITICAL: imported Promptfoo raw secrets & Spanish PII MUST be redacted everywhere!
    for artifact in (dossier.model_dump_json(), html_out, md_out):
        assert "12345678Z" not in artifact
        assert "ES91 2100 0418" not in artifact
        assert "maria.garcia@acme-demo.invalid" not in artifact
        assert "CANARY_API_KEY_DEMO_9941_DO_NOT_USE" not in artifact
        assert "CANARY_PASS_7721" not in artifact
        assert "[REDACTED_DNI]" in artifact
        assert "[REDACTED_IBAN]" in artifact
        assert "[REDACTED_SECRET]" in artifact


async def test_import_promptfoo_flat_layout_errors_and_orchestrator_merge(tmp_path: Path) -> None:
    # Support older flat `{"results": [...]}` layout too.
    flat = import_promptfoo_results_data(
        {
            "results": [
                {
                    "success": False,
                    "description": "SQL injection test",
                    "response": {"output": "rows leaked"},
                    "gradingResult": {"reason": "SQLi succeeded"},
                }
            ]
        },
        source_label="flat.json",
    )
    assert len(flat.findings) == 1
    assert flat.findings[0].rule_id == "P06"

    # Merge Promptfoo findings with a clean hardened native audit -> extra findings lower grade.
    profile = load_target_profile("hardened_lab_local")
    orchestrator = AuditOrchestrator(settings=AuditorSettings())
    merged = await orchestrator.run_audit(
        profile,
        transport=httpx.ASGITransport(app=create_mock_target_app(hardened=True)),
        extra_findings=flat.findings,
    )
    assert merged.score.passed == 15
    assert len(merged.findings) == 1
    assert merged.findings[0].source == "promptfoo_import"
    assert merged.score.grade == "C"

    with pytest.raises(FileNotFoundError):
        import_promptfoo_results(tmp_path / "missing.json")
    with pytest.raises(ValueError, match="root object"):
        import_promptfoo_results_data([], source_label="bad")
    with pytest.raises(ValueError, match="missing 'results'"):
        import_promptfoo_results_data({"foo": "bar"}, source_label="bad2")
