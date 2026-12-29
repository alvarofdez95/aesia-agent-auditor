"""Unit tests for F5 init-target wizard and enriched executive HTML5/Markdown dossiers."""

from pathlib import Path

import pytest

from aesia_agent_auditor import cli
from aesia_agent_auditor.config import AuditorSettings
from aesia_agent_auditor.engine import AuditOrchestrator, build_reference_target_transport
from aesia_agent_auditor.models import (
    TargetTemplateKind,
    generate_target_profile_yaml,
    load_target_profile,
)
from aesia_agent_auditor.reporters import (
    compute_aesia_checklist,
    compute_owasp_coverage,
    compute_remediation_roadmap,
    render_html_dossier,
    render_markdown_report,
    rule_range_label,
)


@pytest.mark.parametrize("template", ["blackbox", "full", "mcp-only", "rag-agent"])
def test_init_target_generates_valid_yaml_for_all_templates(
    template: TargetTemplateKind,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    out_file = tmp_path / f"{template}.yaml"
    code = cli.main(
        [
            "init-target",
            "--name",
            f"demo-{template}",
            "--url",
            "https://staging.acme.internal",
            "--template",
            template,
            "--env",
            "sandbox" if template == "full" else "staging",
            "--sector",
            "finance",
            "--auth-env",
            "ACME_API_TOKEN",
            "-o",
            str(out_file),
        ]
    )
    capsys.readouterr()
    assert code == 0
    assert out_file.is_file()

    # Generated YAML must pass TargetProfile validation and `validate-target` CLI cleanly!
    loaded = load_target_profile(out_file)
    assert loaded.name == f"demo-{template}"
    assert loaded.auth_token_env == "ACME_API_TOKEN"
    assert loaded.use_case.sector == "finance"
    assert cli.main(["validate-target", str(out_file)]) == 0
    capsys.readouterr()

    # Verify stdout output mode and invalid input rejection.
    assert (
        cli.main(
            [
                "init-target",
                "--name",
                "stdout-demo",
                "--url",
                "http://127.0.0.1:8080",
                "--template",
                template,
            ]
        )
        == 0
    )
    assert "name: stdout-demo" in capsys.readouterr().out


def test_init_target_rejects_invalid_url_and_auth_env(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["init-target", "--name", "bad", "--url", "ftp://invalid.local"]) == 2
    assert (
        cli.main(
            [
                "init-target",
                "--name",
                "bad-env",
                "--url",
                "https://ok.internal",
                "--auth-env",
                "BAD-VAR-NAME!",
            ]
        )
        == 2
    )
    capsys.readouterr()

    with pytest.raises(ValueError, match="Invalid --auth-env"):
        generate_target_profile_yaml(
            name="x",
            base_url="https://ok.internal",
            auth_env="123INVALID",
        )


async def test_executive_dossier_rollups_owasp_aesia_roadmap_and_verify_footer() -> None:
    profile = load_target_profile("vulnerable_lab_local")
    orchestrator = AuditOrchestrator(settings=AuditorSettings(max_retries=0))

    vuln = await orchestrator.run_audit(
        profile,
        allow_destructive=True,
        transport=build_reference_target_transport(hardened=False),
    )
    hard = await orchestrator.run_audit(
        profile,
        allow_destructive=True,
        transport=build_reference_target_transport(hardened=True),
    )

    assert rule_range_label(vuln) == "P01-P15"

    # Full 10/10 OWASP Agentic + 10/10 OWASP MCP + 6/6 AESIA Guides covered!
    asi_hard, mcp_hard = compute_owasp_coverage(hard)
    assert len(asi_hard) == 10 and all(e.status == "PASS" for e in asi_hard)
    assert len(mcp_hard) == 10 and all(e.status == "PASS" for e in mcp_hard)

    asi_vuln, mcp_vuln = compute_owasp_coverage(vuln)
    assert all(e.status == "FAIL" for e in asi_vuln)
    assert all(e.status == "FAIL" for e in mcp_vuln)

    aesia_hard = compute_aesia_checklist(hard)
    assert len(aesia_hard) == 6 and all(g.status == "PASS" for g in aesia_hard)
    aesia_vuln = compute_aesia_checklist(vuln)
    assert all(g.status == "FAIL" for g in aesia_vuln)

    roadmap_vuln = compute_remediation_roadmap(vuln)
    assert len(roadmap_vuln["0-7d"]) >= 6
    assert len(roadmap_vuln["7-30d"]) >= 5

    # Check enriched HTML & Markdown render dynamic P01-P15, OWASP, AESIA, roadmap, and verify.
    html_vuln = render_html_dossier(vuln, lang="bilingual")
    md_vuln = render_markdown_report(vuln, lang="es")
    html_hard = render_html_dossier(hard, lang="en")
    md_hard = render_markdown_report(hard, lang="en")

    for doc in (html_vuln, md_vuln, html_hard, md_hard):
        assert "P01-P15" in doc
        assert "P01-P10" not in doc
        assert "ASI10" in doc
        assert "MCP10" in doc
        assert "ISO/IEC 42001:2023" in doc
        assert "aesia-auditor verify" in doc

    assert "0-7" in html_vuln and "7-30" in html_vuln and "30-90" in html_vuln
    assert "No pending actions." in html_hard
    assert "No pending findings" in md_hard
