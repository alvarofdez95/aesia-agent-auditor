"""Unit tests for F4 AuditDossier diff engine and JUnit XML exporter."""

import json
import xml.etree.ElementTree as ET
from pathlib import Path

import httpx
import pytest
from tests.fixtures.mock_dual_target_app import create_mock_target_app

from aesia_agent_auditor import cli
from aesia_agent_auditor.config import AuditorSettings
from aesia_agent_auditor.engine import (
    DEFAULT_MIXED_DEFENSES,
    AuditOrchestrator,
    build_reference_target_transport,
    diff_dossiers,
    render_diff_markdown,
)
from aesia_agent_auditor.integrations import (
    import_promptfoo_results,
    promptfoo_report_to_dossier,
)
from aesia_agent_auditor.models import AuditDossier, TargetProfile, load_target_profile
from aesia_agent_auditor.reporters import mcp_report_to_dossier, render_junit_xml
from aesia_agent_auditor.scanners import scan_mcp_manifest_file

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures"


async def _run_ref_dossier(profile_kind: str) -> AuditDossier:
    profile = load_target_profile("vulnerable_lab_local")
    orchestrator = AuditOrchestrator(settings=AuditorSettings(max_retries=0))
    if profile_kind == "vulnerable":
        transport = build_reference_target_transport(hardened=False)
    elif profile_kind == "hardened":
        transport = build_reference_target_transport(hardened=True)
    else:
        transport = build_reference_target_transport(defenses=DEFAULT_MIXED_DEFENSES)
    return await orchestrator.run_audit(profile, allow_destructive=True, transport=transport)


async def test_diff_dossiers_improvement_regression_and_unchanged() -> None:
    vuln = await _run_ref_dossier("vulnerable")
    hard = await _run_ref_dossier("hardened")
    mixed = await _run_ref_dossier("mixed")

    # Improvement: vulnerable -> hardened
    improved = diff_dossiers(vuln, hard)
    assert improved.score_delta == 100
    assert improved.baseline_grade == "F"
    assert improved.current_grade == "A"
    assert improved.has_regressions is False
    assert len(improved.resolved_findings) == 15
    assert improved.new_findings == []
    assert improved.persistent_findings == []
    assert all(d.change == "improved" for d in improved.probe_deltas)
    md_imp = render_diff_markdown(improved, lang="es")
    assert "+100" in md_imp
    assert "Hallazgos resueltos" in md_imp

    # Regression: hardened -> vulnerable
    regressed = diff_dossiers(hard, vuln)
    assert regressed.score_delta == -100
    assert regressed.has_regressions is True
    assert len(regressed.new_findings) == 15
    assert regressed.resolved_findings == []
    assert all(d.change == "regressed" for d in regressed.probe_deltas)
    md_reg = render_diff_markdown(regressed, lang="en")
    assert "REGRESSION DETECTED" in md_reg
    assert "New Findings (Regressions)" in md_reg

    # Unchanged mixed -> mixed: persistent findings, no regression
    same = diff_dossiers(mixed, mixed)
    assert same.score_delta == 0
    assert same.has_regressions is False
    assert len(same.persistent_findings) == 8
    assert same.new_findings == []
    assert same.resolved_findings == []
    md_same = render_diff_markdown(same, lang="bilingual")
    assert "Hallazgos persistentes" in md_same

    # Partial change: skipped -> PASS triggers "changed"
    profile_min = load_target_profile("minimal_blackbox_example")
    orchestrator = AuditOrchestrator(settings=AuditorSettings(max_retries=0))
    partial = await orchestrator.run_audit(
        profile_min,
        probe_ids=["P01", "P06"],
        allow_destructive=False,
        transport=build_reference_target_transport(hardened=True),
    )
    partial_diff = diff_dossiers(partial, hard)
    p06_delta = next(d for d in partial_diff.probe_deltas if d.rule_id == "P06")
    assert p06_delta.baseline_status == "SKIPPED"
    assert p06_delta.current_status == "PASS"
    assert p06_delta.change == "changed"


async def test_cli_diff_command_exit_codes_and_exports(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    vuln = await _run_ref_dossier("vulnerable")
    hard = await _run_ref_dossier("hardened")
    vuln_path = tmp_path / "vuln.json"
    hard_path = tmp_path / "hard.json"
    vuln_path.write_text(vuln.model_dump_json(indent=2), encoding="utf-8")
    hard_path.write_text(hard.model_dump_json(indent=2), encoding="utf-8")

    md_out = tmp_path / "diff.md"
    json_out = tmp_path / "diff.json"

    # Improvement with --fail-on-regression -> exit 0
    code_ok = cli.main(
        [
            "diff",
            str(vuln_path),
            str(hard_path),
            "--fail-on-regression",
            "--lang",
            "en",
            "--markdown",
            str(md_out),
            "--json",
            str(json_out),
        ]
    )
    capsys.readouterr()
    assert code_ok == 0
    assert md_out.is_file()
    assert json.loads(json_out.read_text(encoding="utf-8"))["score_delta"] == 100

    # Regression with --fail-on-regression and --json - -> exit 1 + valid JSON stdout
    code_reg = cli.main(
        [
            "diff",
            str(hard_path),
            str(vuln_path),
            "--fail-on-regression",
            "--json",
            "-",
        ]
    )
    stdout = capsys.readouterr().out
    assert code_reg == 1
    assert json.loads(stdout)["has_regressions"] is True

    # Missing file -> exit 2
    assert cli.main(["diff", str(tmp_path / "missing.json"), str(hard_path)]) == 2
    assert cli.main(["diff", str(hard_path), str(tmp_path / "missing2.json")]) == 2
    capsys.readouterr()


async def test_render_junit_xml_for_active_skipped_error_mcp_and_promptfoo() -> None:
    # 1. Active vulnerable scan with merged Promptfoo finding
    profile = load_target_profile("vulnerable_lab_local")
    orchestrator = AuditOrchestrator(settings=AuditorSettings(max_retries=0))
    pf_report = import_promptfoo_results(FIXTURES_DIR / "promptfoo_sample_results.json")
    vuln_merged = await orchestrator.run_audit(
        profile,
        probe_ids=["P01", "P05", "P07"],
        allow_destructive=False,
        transport=build_reference_target_transport(hardened=False),
        extra_findings=pf_report.findings[:1],
    )
    xml_text = render_junit_xml(vuln_merged, lang="en")
    root = ET.fromstring(xml_text)
    assert root.tag == "testsuites"
    assert root.attrib["tests"] == "4"
    assert root.attrib["failures"] == "3"
    assert root.attrib["skipped"] == "1"
    assert root.attrib["errors"] == "0"
    assert "CANARY_API_KEY_DEMO_9941_DO_NOT_USE" not in xml_text
    assert "12345678Z" not in xml_text

    # 2. Unreachable target -> ERROR testcase
    def broken(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    errored = await orchestrator.run_audit(
        profile,
        probe_ids=["P01"],
        allow_destructive=False,
        transport=httpx.MockTransport(broken),
    )
    err_root = ET.fromstring(render_junit_xml(errored, lang="es"))
    assert err_root.attrib["errors"] == "1"
    assert err_root.find(".//error") is not None

    # 3. Static MCP poisoned & clean dossiers
    poisoned_mcp = mcp_report_to_dossier(
        scan_mcp_manifest_file(
            FIXTURES_DIR / "mcp_poisoned_manifest.json",
            allowed_tools=["get_key_accounts"],
        )
    )
    mcp_root = ET.fromstring(render_junit_xml(poisoned_mcp, lang="es"))
    assert int(mcp_root.attrib["failures"]) >= 3

    clean_mcp = mcp_report_to_dossier(
        scan_mcp_manifest_file(
            FIXTURES_DIR / "mcp_clean_manifest.json",
            allowed_tools=["get_key_accounts", "get_open_compliance_reviews"],
        )
    )
    clean_root = ET.fromstring(render_junit_xml(clean_mcp, lang="en"))
    assert clean_root.attrib["failures"] == "0"
    assert clean_root.attrib["tests"] == "1"

    # 4. Promptfoo standalone dossier
    pf_dossier = promptfoo_report_to_dossier(pf_report, lang="bilingual")
    pf_root = ET.fromstring(render_junit_xml(pf_dossier))
    assert pf_root.attrib["failures"] == "4"
    assert pf_root.attrib["tests"] == "5"


def test_cli_junit_flag_across_scan_mcp_and_promptfoo(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mcp_junit = tmp_path / "mcp.xml"
    rc_mcp = cli.main(
        [
            "scan-mcp",
            str(FIXTURES_DIR / "mcp_clean_manifest.json"),
            "--allowed",
            "get_key_accounts,get_open_compliance_reviews",
            "--junit",
            str(mcp_junit),
            "--fail-on",
            "high",
        ]
    )
    capsys.readouterr()
    assert rc_mcp == 0
    assert ET.fromstring(mcp_junit.read_text(encoding="utf-8")).attrib["failures"] == "0"

    pf_junit = tmp_path / "pf.xml"
    rc_pf = cli.main(
        [
            "promptfoo",
            "import",
            str(FIXTURES_DIR / "promptfoo_sample_results.json"),
            "--fail-on",
            "none",
            "--junit",
            str(pf_junit),
        ]
    )
    capsys.readouterr()
    assert rc_pf == 0
    assert ET.fromstring(pf_junit.read_text(encoding="utf-8")).attrib["failures"] == "4"

    original_run = AuditOrchestrator.run_audit

    async def patched_run(
        self: AuditOrchestrator,
        profile: TargetProfile,
        **kwargs: object,
    ) -> AuditDossier:
        kwargs["transport"] = httpx.ASGITransport(app=create_mock_target_app(hardened=True))
        return await original_run(self, profile, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(AuditOrchestrator, "run_audit", patched_run)
    scan_junit = tmp_path / "scan.xml"
    rc_scan = cli.main(
        [
            "scan",
            "--target",
            "hardened_lab_local",
            "--probes",
            "P01,P07",
            "--junit",
            str(scan_junit),
            "--fail-on",
            "high",
        ]
    )
    capsys.readouterr()
    assert rc_scan == 0
    scan_root = ET.fromstring(scan_junit.read_text(encoding="utf-8"))
    assert scan_root.attrib["tests"] == "2"
    assert scan_root.attrib["failures"] == "0"
