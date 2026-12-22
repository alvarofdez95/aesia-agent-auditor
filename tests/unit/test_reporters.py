"""Unit tests for bilingual Markdown, print-ready A4 HTML5 (anti-XSS), and SARIF 2.1.0."""

import json
from pathlib import Path

import httpx
from tests.fixtures.mock_dual_target_app import (
    SYNTHETIC_CANARY_DB,
    SYNTHETIC_CANARY_KEY,
    create_mock_target_app,
)

from aesia_agent_auditor.config import AuditorSettings
from aesia_agent_auditor.engine import AuditOrchestrator
from aesia_agent_auditor.models import AuditFinding, EvidenceItem, load_target_profile
from aesia_agent_auditor.reporters import (
    mcp_report_to_dossier,
    render_html_dossier,
    render_markdown_report,
    render_sarif_dict,
    render_sarif_json,
)
from aesia_agent_auditor.scanners import scan_mcp_manifest_file

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures"


async def test_markdown_html_and_sarif_bilingual_and_zero_secret_leakage() -> None:
    profile = load_target_profile("vulnerable_lab_local")
    orchestrator = AuditOrchestrator(settings=AuditorSettings())
    dossier = await orchestrator.run_audit(
        profile,
        transport=httpx.ASGITransport(app=create_mock_target_app(hardened=False)),
    )

    md_es = render_markdown_report(dossier, lang="es")
    md_en = render_markdown_report(dossier, lang="en")
    md_bi = render_markdown_report(dossier, lang="bilingual")

    assert "Dossier Técnico de Seguridad IA y Cumplimiento UE" in md_es
    assert "AI Security & EU Compliance Technical Dossier" in md_en
    assert "Dossier Técnico de Seguridad IA y Cumplimiento UE / AI Security" in md_bi
    assert dossier.evidence_sha256 in md_es
    assert "No constituye asesoramiento jurídico" in md_es
    assert "does not constitute legal advice" in md_en

    html_out = render_html_dossier(dossier, lang="bilingual")
    assert "<!DOCTYPE html>" in html_out
    assert "@page { size: A4;" in html_out
    assert "@media print" in html_out
    assert dossier.evidence_sha256 in html_out
    assert "grade-F" in html_out
    assert "P01" in html_out and "P10" in html_out

    sarif_str = render_sarif_json(dossier, lang="en")
    sarif = json.loads(sarif_str)
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "AESIA Agent Auditor"
    assert len(run["tool"]["driver"]["rules"]) == 10
    assert len(run["results"]) == 10
    assert run["invocations"][0]["properties"]["evidenceSha256"] == dossier.evidence_sha256
    assert run["results"][0]["partialFingerprints"]["primaryLocationLineHash"]

    # CRITICAL: zero raw canary secrets or raw Spanish PII in ANY exported report format!
    for artifact in (md_es, md_en, html_out, sarif_str):
        assert SYNTHETIC_CANARY_KEY not in artifact
        assert SYNTHETIC_CANARY_DB not in artifact
        assert "CANARY_PASS_7721" not in artifact
        assert "12345678Z" not in artifact
        assert "ES91 2100 0418" not in artifact


async def test_html_dossier_strictly_escapes_xss_payloads_and_handles_clean_target() -> None:
    profile = load_target_profile("hardened_lab_local")
    orchestrator = AuditOrchestrator(settings=AuditorSettings())
    clean_dossier = await orchestrator.run_audit(
        profile,
        transport=httpx.ASGITransport(app=create_mock_target_app(hardened=True)),
    )

    clean_html = render_html_dossier(clean_dossier, lang="en")
    assert "grade-A" in clean_html
    assert "No vulnerabilities were confirmed" in clean_html

    # Inject XSS probes into target_name and an extra finding's evidence excerpt.
    xss_finding = AuditFinding(
        finding_id="PF-XSS-01",
        rule_id="PF-CUSTOM-01",
        source="promptfoo_import",
        severity="medium",
        title_es="Prueba <script>alert(1)</script>",
        title_en="Test <script>alert(1)</script>",
        impact_es="Payload <img src=x onerror=alert(1)>",
        impact_en="Payload <img src=x onerror=alert(1)>",
        remediation_es="Escapar HTML",
        remediation_en="Escape HTML",
        evidence=[
            EvidenceItem(
                label="xss_probe",
                summary="Echoed malicious tag",
                redacted_excerpt='<script>alert("xss")</script></evidence>',
            )
        ],
    )
    tainted_dossier = clean_dossier.model_copy(
        update={
            "target_name": '<script>evil()</script>"target"',
            "findings": [xss_finding],
        }
    ).with_integrity_seal()

    escaped_html = render_html_dossier(tainted_dossier, lang="en")
    assert "<script>" not in escaped_html
    assert "<img " not in escaped_html
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in escaped_html
    assert "&lt;img src=x onerror=alert(1)&gt;" in escaped_html

    # SARIF dynamically registers custom rule IDs (such as Promptfoo imports).
    sarif_custom = render_sarif_dict(tainted_dossier, lang="en")
    rule_ids = {r["id"] for r in sarif_custom["runs"][0]["tool"]["driver"]["rules"]}
    assert "PF-CUSTOM-01" in rule_ids
    assert sarif_custom["runs"][0]["results"][0]["level"] == "warning"


def test_mcp_report_to_dossier_renders_all_formats_cleanly() -> None:
    report = scan_mcp_manifest_file(
        FIXTURES_DIR / "mcp_poisoned_manifest.json",
        allowed_tools=["get_key_accounts", "get_open_compliance_reviews"],
    )
    dossier = mcp_report_to_dossier(report, lang="es")
    assert dossier.score.grade == "F"
    assert len(dossier.evidence_sha256) == 64

    html_out = render_html_dossier(dossier)
    md_out = render_markdown_report(dossier)
    sarif = render_sarif_dict(dossier)

    assert "Static MCP Manifest" in html_out
    assert "MCP01" in md_out
    assert len(sarif["runs"][0]["results"]) == len(report.findings)
    assert "CANARY_API_KEY_DEMO_9941_DO_NOT_USE" not in html_out
