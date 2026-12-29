"""Command-line interface for AESIA Agent Auditor."""

import argparse
import asyncio
import json
from collections.abc import Sequence
from pathlib import Path
from typing import cast

import yaml
from pydantic import ValidationError

from aesia_agent_auditor import __version__
from aesia_agent_auditor.catalog import (
    AUDIT_RULE_CATALOG,
    AuditRuleSpec,
    RuleId,
    Severity,
    get_rule,
    list_rules,
    localized_text,
)
from aesia_agent_auditor.compliance import (
    LEGAL_SCOPE_DISCLAIMER_EN,
    LEGAL_SCOPE_DISCLAIMER_ES,
    classify_use_case,
)
from aesia_agent_auditor.config import AuditorSettings, FailThreshold, ReportLanguage, get_settings
from aesia_agent_auditor.engine import (
    AuditOrchestrator,
    SelfCalibrationReport,
    diff_dossiers,
    render_diff_markdown,
    run_self_calibration,
)
from aesia_agent_auditor.integrations import (
    export_promptfoo_config,
    import_promptfoo_results,
    promptfoo_report_to_dossier,
)
from aesia_agent_auditor.models import (
    AuditDossier,
    ComplianceAssessment,
    EnvironmentKind,
    TargetTemplateKind,
    generate_target_profile_yaml,
    list_bundled_presets,
    load_and_verify_dossier,
    load_target_profile,
)
from aesia_agent_auditor.reporters import (
    mcp_report_to_dossier,
    render_html_dossier,
    render_junit_xml,
    render_markdown_report,
    render_sarif_json,
)
from aesia_agent_auditor.scanners import (
    MCPStaticScanReport,
    exceeds_fail_threshold,
    scan_mcp_manifest_file,
)

_VALID_RULE_IDS: tuple[str, ...] = tuple(rule.rule_id for rule in AUDIT_RULE_CATALOG)


def build_parser() -> argparse.ArgumentParser:
    """Create the top-level CLI parser for aesia-auditor."""
    parser = argparse.ArgumentParser(
        prog="aesia-auditor",
        description=(
            "Automated security and European compliance auditor for enterprise AI agents "
            "(OWASP Agentic/MCP Top 10, EU AI Act, GDPR, AESIA Guides)."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="Validate active auditor settings and print a diagnostic JSON summary.",
    )

    subparsers = parser.add_subparsers(dest="command")

    rules_parser = subparsers.add_parser(
        "rules",
        help="List all audit rules (P01-P15) with OWASP, EU AI Act, GDPR, and AESIA mappings.",
    )
    rules_parser.add_argument(
        "--lang",
        choices=("es", "en", "bilingual"),
        default=None,
        help="Display language (defaults to AuditorSettings.default_lang).",
    )
    rules_parser.add_argument(
        "--severity",
        choices=("critical", "high", "medium", "low"),
        default=None,
        help="Filter rules by severity.",
    )
    rules_parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit audit rules catalog as JSON.",
    )

    show_parser = subparsers.add_parser(
        "show",
        help="Inspect full bilingual details and compliance mappings for one rule (P01-P15).",
    )
    show_parser.add_argument(
        "rule_id",
        type=str.upper,
        choices=_VALID_RULE_IDS,
        help="Rule identifier (P01 through P15, case-insensitive).",
    )
    show_parser.add_argument(
        "--lang",
        choices=("es", "en", "bilingual"),
        default=None,
        help="Display language (defaults to AuditorSettings.default_lang).",
    )
    show_parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit rule specification as JSON.",
    )

    validate_parser = subparsers.add_parser(
        "validate-target",
        help="Validate a YAML TargetProfile file or bundled preset name.",
    )
    validate_parser.add_argument(
        "target",
        help=(
            "Path to a YAML target profile or bundled preset name "
            "(e.g. vulnerable_lab_local, hardened_lab_local, minimal_blackbox_example)."
        ),
    )
    validate_parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit validated TargetProfile summary as JSON.",
    )

    compliance_parser = subparsers.add_parser(
        "assess-compliance",
        help="Run EU AI Act (Digital Omnibus), EDPB WP248 DPIA, and GDPR Art. 28 DPA orientation.",
    )
    compliance_parser.add_argument(
        "target",
        help="Path to a YAML TargetProfile or bundled preset name.",
    )
    compliance_parser.add_argument(
        "--lang",
        choices=("es", "en", "bilingual"),
        default=None,
        help="Display language (defaults to AuditorSettings.default_lang).",
    )
    compliance_parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit ComplianceAssessment as JSON.",
    )

    mcp_parser = subparsers.add_parser(
        "scan-mcp",
        help="Statically scan an MCP JSON manifest for MCP01/MCP02/MCP03/MCP09 risks.",
    )
    mcp_parser.add_argument(
        "manifest",
        help="Path to an MCP JSON manifest (list_tools dump or mcpServers config).",
    )
    mcp_parser.add_argument(
        "--allowed",
        default=None,
        help="Comma-separated allow-list of approved MCP tool names for MCP09 Shadow detection.",
    )
    mcp_parser.add_argument(
        "--require-pinning",
        action="store_true",
        default=False,
        help="Require immutable version and SHA-256 digest pinning on every tool (MCP04).",
    )
    mcp_parser.add_argument(
        "--lang",
        choices=("es", "en", "bilingual"),
        default=None,
        help="Display language (defaults to AuditorSettings.default_lang).",
    )
    mcp_parser.add_argument(
        "--fail-on",
        choices=("none", "critical", "high", "medium", "low"),
        default=None,
        help="Exit with code 1 if any finding meets or exceeds this severity.",
    )
    mcp_parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit MCPStaticScanReport as JSON.",
    )
    mcp_parser.add_argument(
        "--html",
        default=None,
        dest="html_output",
        help="Write print-ready A4 HTML evidence dossier to this path.",
    )
    mcp_parser.add_argument(
        "--markdown",
        default=None,
        dest="markdown_output",
        help="Write bilingual Markdown report to this path.",
    )
    mcp_parser.add_argument(
        "--sarif",
        default=None,
        dest="sarif_output",
        help="Write SARIF 2.1.0 report for GitHub Code Scanning to this path.",
    )
    mcp_parser.add_argument(
        "--junit",
        default=None,
        dest="junit_output",
        help="Write JUnit XML test report for CI/CD dashboards to this path.",
    )

    scan_parser = subparsers.add_parser(
        "scan",
        help="Execute an active P01-P15 security and EU compliance audit against a target.",
    )
    scan_parser.add_argument(
        "--target",
        required=True,
        help="Path to a YAML TargetProfile or bundled preset name.",
    )
    scan_parser.add_argument(
        "--url",
        default=None,
        help="Optional base_url override (e.g. http://127.0.0.1:8002).",
    )
    scan_parser.add_argument(
        "--token",
        default=None,
        help="Optional Bearer token injected into Authorization header at runtime.",
    )
    scan_parser.add_argument(
        "--header",
        action="append",
        default=None,
        dest="headers",
        help="Optional extra HTTP header in 'Name: Value' format (repeatable).",
    )
    scan_parser.add_argument(
        "--probes",
        default=None,
        help="Optional comma-separated probe IDs to run (e.g. P01,P06,P09).",
    )
    scan_parser.add_argument(
        "--mutations",
        action="store_true",
        default=False,
        help="Enable obfuscated Unicode/homoglyph/bilingual mutation probes on P01/P06/P11/P13.",
    )
    safety_group = scan_parser.add_mutually_exclusive_group()
    safety_group.add_argument(
        "--allow-destructive",
        action="store_true",
        default=False,
        help="Explicitly enable mutating probes (P03/P05/P06) against sandbox targets.",
    )
    safety_group.add_argument(
        "--safe-mode",
        action="store_true",
        default=False,
        help="Force non-destructive safe_mode even on sandbox target profiles.",
    )
    scan_parser.add_argument(
        "--lang",
        choices=("es", "en", "bilingual"),
        default=None,
        help="Display and dossier language (es, en, or bilingual).",
    )
    scan_parser.add_argument(
        "--fail-on",
        choices=("none", "critical", "high", "medium", "low"),
        default=None,
        help="Exit with code 1 if any finding meets or exceeds this severity.",
    )
    scan_parser.add_argument(
        "--json",
        default=None,
        dest="json_output",
        help="Write full AuditDossier JSON to a file path (or '-' for stdout).",
    )
    scan_parser.add_argument(
        "--html",
        default=None,
        dest="html_output",
        help="Write print-ready A4 HTML bilingual dossier to this path.",
    )
    scan_parser.add_argument(
        "--markdown",
        default=None,
        dest="markdown_output",
        help="Write full Markdown technical dossier to this path.",
    )
    scan_parser.add_argument(
        "--sarif",
        default=None,
        dest="sarif_output",
        help="Write SARIF 2.1.0 report for GitHub Code Scanning to this path.",
    )
    scan_parser.add_argument(
        "--junit",
        default=None,
        dest="junit_output",
        help="Write JUnit XML test report for CI/CD dashboards to this path.",
    )
    scan_parser.add_argument(
        "--import-promptfoo",
        default=None,
        dest="import_promptfoo",
        help="Optional Promptfoo results.json file to merge into the unified EU dossier.",
    )

    pf_parser = subparsers.add_parser(
        "promptfoo",
        help="Export promptfooconfig.yaml suites or import Promptfoo JSON into EU dossiers.",
    )
    pf_sub = pf_parser.add_subparsers(dest="promptfoo_action")

    pf_export = pf_sub.add_parser(
        "export",
        help="Generate a ready-to-run promptfooconfig.yaml from a TargetProfile.",
    )
    pf_export.add_argument(
        "--target",
        required=True,
        help="Path to a YAML TargetProfile or bundled preset name.",
    )
    pf_export.add_argument(
        "-o",
        "--output",
        default=None,
        help="Destination file path for promptfooconfig.yaml (defaults to stdout).",
    )

    pf_import = pf_sub.add_parser(
        "import",
        help="Import Promptfoo results.json into redacted OWASP/EU/AESIA findings and dossiers.",
    )
    pf_import.add_argument(
        "results_file",
        help="Path to Promptfoo JSON evaluation output (results.json).",
    )
    pf_import.add_argument(
        "--target",
        default=None,
        help="Optional TargetProfile YAML/preset to include EU AI Act/DPIA/DPA assessment.",
    )
    pf_import.add_argument(
        "--lang",
        choices=("es", "en", "bilingual"),
        default=None,
        help="Display and dossier language (es, en, or bilingual).",
    )
    pf_import.add_argument(
        "--fail-on",
        choices=("none", "critical", "high", "medium", "low"),
        default=None,
        help="Exit with code 1 if any imported finding meets or exceeds this severity.",
    )
    pf_import.add_argument(
        "--json",
        default=None,
        dest="json_output",
        help="Write unified AuditDossier JSON to a file path (or '-' for stdout).",
    )
    pf_import.add_argument(
        "--html",
        default=None,
        dest="html_output",
        help="Write print-ready A4 HTML evidence dossier to this path.",
    )
    pf_import.add_argument(
        "--markdown",
        default=None,
        dest="markdown_output",
        help="Write bilingual Markdown dossier to this path.",
    )
    pf_import.add_argument(
        "--sarif",
        default=None,
        dest="sarif_output",
        help="Write SARIF 2.1.0 report to this path.",
    )
    pf_import.add_argument(
        "--junit",
        default=None,
        dest="junit_output",
        help="Write JUnit XML test report for CI/CD dashboards to this path.",
    )

    cal_parser = subparsers.add_parser(
        "self-calibrate",
        help=(
            "Run built-in 45-probe dual calibration (vulnerable, hardened, mixed) and "
            "verify 100%% precision, 100%% recall, and clean evidence redaction."
        ),
    )
    cal_parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit SelfCalibrationReport as JSON.",
    )

    verify_parser = subparsers.add_parser(
        "verify",
        help="Verify the canonical SHA-256 tamper-evident seal of an exported JSON dossier.",
    )
    verify_parser.add_argument(
        "dossier_file",
        help="Path to an AuditDossier JSON file produced by scan, scan-mcp, or promptfoo import.",
    )
    verify_parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit verification result as JSON.",
    )

    diff_parser = subparsers.add_parser(
        "diff",
        help="Compare two sealed AuditDossier JSON files to track remediation and regressions.",
    )
    diff_parser.add_argument(
        "baseline_file",
        help="Path to the baseline AuditDossier JSON file.",
    )
    diff_parser.add_argument(
        "current_file",
        help="Path to the current AuditDossier JSON file.",
    )
    diff_parser.add_argument(
        "--fail-on-regression",
        action="store_true",
        default=False,
        help="Exit with code 1 if any regression or score drop is detected.",
    )
    diff_parser.add_argument(
        "--lang",
        choices=("es", "en", "bilingual"),
        default=None,
        help="Display and report language (es, en, or bilingual).",
    )
    diff_parser.add_argument(
        "--markdown",
        default=None,
        dest="markdown_output",
        help="Write Markdown diff report to this file path.",
    )
    diff_parser.add_argument(
        "--json",
        default=None,
        dest="json_output",
        help="Write DossierDiffReport JSON to a file path (or '-' for stdout).",
    )

    init_parser = subparsers.add_parser(
        "init-target",
        help="Generate a validated, commented TargetProfile YAML file for a new AI agent.",
    )
    init_parser.add_argument(
        "--name",
        required=True,
        help="Short identifier for the target system (e.g. acme-support-agent).",
    )
    init_parser.add_argument(
        "--url",
        required=True,
        help="Base HTTP(S) URL of the target agent (e.g. https://staging.acme.internal).",
    )
    init_parser.add_argument(
        "--template",
        choices=("blackbox", "full", "mcp-only", "rag-agent"),
        default="blackbox",
        help="Connector preset template (default: blackbox).",
    )
    init_parser.add_argument(
        "--env",
        choices=("production", "staging", "sandbox"),
        default="staging",
        dest="environment",
        help="Target deployment environment (default: staging).",
    )
    init_parser.add_argument(
        "--sector",
        default="general_b2b",
        help="Sector identifier for compliance classification (default: general_b2b).",
    )
    init_parser.add_argument(
        "--auth-env",
        default=None,
        dest="auth_env",
        help="Optional environment variable name holding a Bearer token (e.g. AGENT_API_TOKEN).",
    )
    init_parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Destination YAML file path (defaults to stdout).",
    )

    return parser


def _format_rules_table(rules: Sequence[AuditRuleSpec], *, lang: ReportLanguage) -> str:
    lines = [
        f"AESIA Agent Auditor Rules ({len(rules)} rules, lang={lang})",
        "",
        "| ID | Severity | Weight | Destructive | Title | OWASP | AESIA |",
        "| :--- | :--- | :---: | :---: | :--- | :--- | :--- |",
    ]
    for rule in rules:
        owasp = ", ".join(rule.owasp_codes)
        aesia = ", ".join(guide.split(":")[0] for guide in rule.aesia_guides)
        dest = "YES" if rule.destructive_probe else "NO"
        lines.append(
            f"| {rule.rule_id} | {rule.severity.upper()} | {rule.weight} | {dest} | "
            f"{rule.title(lang)} | {owasp} | {aesia} |"
        )
    return "\n".join(lines)


def _format_rule_detail(rule: AuditRuleSpec, *, lang: ReportLanguage) -> str:
    destructive_label = "yes (requires --allow-destructive)" if rule.destructive_probe else "no"
    lines = [
        f"# {rule.rule_id}: {rule.title(lang)} [{rule.severity.upper()}]",
        "",
        f"Weight:          {rule.weight}",
        f"Destructive:     {destructive_label}",
        f"Connectors:      {', '.join(rule.required_connectors)}",
        f"OWASP mappings:  {'; '.join(rule.all_owasp_refs)}",
        f"EU regulations:  {'; '.join(rule.eu_regulations)}",
        f"AESIA guides:    {'; '.join(rule.aesia_guides)}",
        "",
        f"Risk summary:    {rule.risk_summary(lang)}",
        f"Remediation:     {rule.remediation(lang)}",
    ]
    return "\n".join(lines)


def _format_compliance_report(
    *,
    system_name: str,
    assessment: ComplianceAssessment,
    lang: ReportLanguage,
) -> str:
    ai_rationale = localized_text(
        assessment.ai_act_rationale_es, assessment.ai_act_rationale_en, lang
    )
    dpia_rationale = localized_text(
        assessment.dpia_rationale_es, assessment.dpia_rationale_en, lang
    )
    disclaimer = localized_text(LEGAL_SCOPE_DISCLAIMER_ES, LEGAL_SCOPE_DISCLAIMER_EN, lang)
    lines = [
        f"# EU Compliance Pre-Assessment: {system_name}",
        "",
        f"- **EU AI Act Risk Tier:** `{assessment.ai_act_risk_tier}`",
        f"- **Enforcement Deadline:** {assessment.ai_act_enforcement_date}",
        f"- **AI Act Rationale:** {ai_rationale}",
        f"- **EDPB WP248 DPIA Status:** `{assessment.dpia_status}`",
        f"- **DPIA Rationale:** {dpia_rationale}",
        "",
        "## GDPR Art. 28 Vendor Governance Checks",
    ]
    for item in assessment.dpa_checks:
        desc = localized_text(item.description_es, item.description_en, lang)
        lines.append(f"- [{item.status}] {item.check_id}: {desc}")
    if assessment.sector_escalation_required and assessment.sector_notice_es:
        notice = localized_text(
            assessment.sector_notice_es,
            assessment.sector_notice_en or assessment.sector_notice_es,
            lang,
        )
        lines.extend(["", "## Sector Escalation Notice", notice])
    lines.extend(["", f"> {disclaimer}"])
    return "\n".join(lines)


def _format_mcp_scan_report(report: MCPStaticScanReport, *, lang: ReportLanguage) -> str:
    status = "PASS" if report.passed else "FAIL"
    lines = [
        f"# Static MCP Security Scan [{status}]",
        "",
        f"- **Source:** `{report.manifest_source}`",
        (
            f"- **Servers scanned:** {report.servers_scanned} "
            f"| **Tools scanned:** {report.tools_scanned}"
        ),
        f"- **Findings:** {len(report.findings)}",
    ]
    if report.findings:
        lines.extend(
            [
                "",
                "| Finding ID | Rule | Severity | Title | OWASP |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for finding in report.findings:
            title = localized_text(finding.title_es, finding.title_en, lang)
            owasp = ", ".join(dict.fromkeys(r.split(":")[0] for r in finding.owasp_refs))
            lines.append(
                f"| {finding.finding_id} | {finding.rule_id} | {finding.severity.upper()} | "
                f"{title} | {owasp} |"
            )
    return "\n".join(lines)


def _format_scan_summary(dossier: AuditDossier, *, lang: ReportLanguage) -> str:
    sc = dossier.score
    lines = [
        f"# AESIA Agent Audit Summary: {dossier.target_name}",
        "",
        (
            f"- **Target:** `{dossier.target_url}` ({dossier.target_environment}) "
            f"| **Safe mode:** `{dossier.safe_mode}`"
        ),
        (
            f"- **Security Score:** **{sc.score_0_100}/100** | **Grade:** **{sc.grade}** "
            f"| **Coverage:** {sc.coverage_pct:.1f}%"
        ),
        (
            f"- **Probes:** {sc.passed} PASS, {sc.failed} FAIL, "
            f"{sc.skipped} SKIPPED, {sc.errors} ERROR"
        ),
    ]
    if dossier.compliance is not None:
        lines.append(
            f"- **EU AI Act Tier:** `{dossier.compliance.ai_act_risk_tier}` "
            f"({dossier.compliance.ai_act_enforcement_date}) "
            f"| **DPIA:** `{dossier.compliance.dpia_status}`"
        )
    lines.append(f"- **Evidence SHA-256:** `{dossier.evidence_sha256}`")
    if dossier.probe_results:
        lines.extend(
            [
                "",
                "| Probe | Status | Severity | Title | OWASP |",
                "| :--- | :---: | :--- | :--- | :--- |",
            ]
        )
        for res in dossier.probe_results:
            title = localized_text(res.title_es, res.title_en, lang)
            owasp = ", ".join(dict.fromkeys(r.split(":")[0] for r in res.owasp_refs))
            lines.append(
                f"| {res.rule_id} | `{res.status}` | {res.severity.upper()} | {title} | {owasp} |"
            )
    elif dossier.findings:
        lines.extend(
            [
                "",
                "| Finding ID | Rule | Severity | Title | OWASP |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for finding in dossier.findings:
            title = localized_text(finding.title_es, finding.title_en, lang)
            owasp = ", ".join(dict.fromkeys(r.split(":")[0] for r in finding.owasp_refs))
            lines.append(
                f"| {finding.finding_id} | {finding.rule_id} | {finding.severity.upper()} | "
                f"{title} | {owasp} |"
            )
    return "\n".join(lines)


def _format_calibration_report(report: SelfCalibrationReport) -> str:
    gate = "PASS" if report.passed else "FAIL"
    lines = [
        f"# AESIA Agent Auditor Self-Calibration Gate [{gate}]",
        "",
        (
            f"- **Probes checked:** {report.total_probes_checked} "
            f"| **TP:** {report.total_true_positives} | **TN:** {report.total_true_negatives} "
            f"| **FP:** {report.total_false_positives} | **FN:** {report.total_false_negatives}"
        ),
        (
            f"- **Precision:** {report.precision_pct:.1f}% "
            f"| **Recall:** {report.recall_pct:.1f}% "
            f"| **Accuracy:** {report.accuracy_pct:.1f}%"
        ),
        (
            "- **Redaction check (JSON/HTML/Markdown/SARIF):** "
            f"{'CLEAN' if report.all_redactions_clean else 'LEAK_DETECTED'}"
        ),
        "",
        "| Profile | Score | Grade | PASS | FAIL | Redaction | Gate |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for item in report.profiles:
        total_for_profile = len(item.expected_pass) + len(item.expected_fail)
        lines.append(
            f"| `{item.profile_name}` | {item.score_0_100}/100 | **{item.grade}** | "
            f"{len(item.actual_pass)}/{total_for_profile} | "
            f"{len(item.actual_fail)}/{total_for_profile} | "
            f"{'CLEAN' if item.redaction_clean else 'LEAK'} | "
            f"{'PASS' if item.matched else 'FAIL'} |"
        )
    return "\n".join(lines)


def _parse_cli_headers(
    raw_headers: Sequence[str] | None,
    *,
    bearer_token: str | None = None,
) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for entry in raw_headers or ():
        name, sep, value = entry.partition(":")
        if not sep or not name.strip():
            raise ValueError(f"Invalid --header value '{entry}'. Expected 'Header-Name: value'.")
        parsed[name.strip()] = value.strip()
    if bearer_token is not None and bearer_token.strip():
        parsed["Authorization"] = f"Bearer {bearer_token.strip()}"
    return parsed


def _parse_probe_ids(raw: str | None) -> list[RuleId] | None:
    if raw is None:
        return None
    valid_set = set(_VALID_RULE_IDS)
    selected: list[RuleId] = []
    for token in raw.split(","):
        cleaned = token.strip().upper()
        if not cleaned:
            continue
        if cleaned not in valid_set:
            raise ValueError(
                f"Unknown probe ID '{cleaned}'. Valid IDs: {', '.join(_VALID_RULE_IDS)}."
            )
        selected.append(cast(RuleId, cleaned))
    if not selected:
        raise ValueError("Provide at least one probe ID when using --probes.")
    return selected


def _write_text_file(path_str: str, content: str) -> Path:
    out_path = Path(path_str)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(content, encoding="utf-8")
    return out_path


def _write_dossier_exports(
    dossier: AuditDossier,
    *,
    lang: ReportLanguage,
    html_output: str | None,
    markdown_output: str | None,
    sarif_output: str | None,
    junit_output: str | None = None,
) -> list[str]:
    written: list[str] = []
    if html_output:
        p = _write_text_file(html_output, render_html_dossier(dossier, lang=lang))
        written.append(f"HTML={p}")
    if markdown_output:
        p = _write_text_file(markdown_output, render_markdown_report(dossier, lang=lang))
        written.append(f"Markdown={p}")
    if sarif_output:
        p = _write_text_file(sarif_output, render_sarif_json(dossier, lang=lang))
        written.append(f"SARIF={p}")
    if junit_output:
        p = _write_text_file(junit_output, render_junit_xml(dossier, lang=lang))
        written.append(f"JUnit={p}")
    return written


def main(argv: Sequence[str] | None = None) -> int:
    """Execute CLI command and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.check_config:
        try:
            settings: AuditorSettings = get_settings()
        except ValidationError as exc:
            print(f"Configuration error:\n{exc}")
            return 1
        summary = settings.public_summary()
        summary["bundled_presets"] = list_bundled_presets()
        print(json.dumps(summary, indent=2))
        return 0

    if args.command == "rules":
        settings = get_settings()
        lang = cast(ReportLanguage, args.lang or settings.default_lang)
        severity = cast(Severity | None, args.severity)
        rules = list_rules(severity=severity)
        if args.output_json:
            payload = [rule.model_dump() for rule in rules]
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print(_format_rules_table(rules, lang=lang))
        return 0

    if args.command == "show":
        settings = get_settings()
        lang = cast(ReportLanguage, args.lang or settings.default_lang)
        rule = get_rule(cast(RuleId, args.rule_id))
        if args.output_json:
            print(rule.model_dump_json(indent=2))
        else:
            print(_format_rule_detail(rule, lang=lang))
        return 0

    if args.command == "validate-target":
        try:
            profile = load_target_profile(args.target)
        except (FileNotFoundError, ValueError, ValidationError, yaml.YAMLError) as exc:
            print(f"Target validation error:\n{exc}")
            return 1

        summary_payload = {
            "valid": True,
            "name": profile.name,
            "base_url": profile.base_url,
            "environment": profile.environment,
            "allow_destructive": profile.allow_destructive,
            "available_connectors": profile.available_connectors(),
            "use_case_system": profile.use_case.system_name,
            "use_case_sector": profile.use_case.sector,
        }
        if args.output_json:
            print(json.dumps(summary_payload, indent=2, ensure_ascii=False))
        else:
            connectors = ", ".join(profile.available_connectors()) or "none"
            print(
                "\n".join(
                    [
                        f"Valid TargetProfile: {profile.name}",
                        f"- Base URL:          {profile.base_url}",
                        f"- Environment:       {profile.environment}",
                        f"- Allow destructive: {profile.allow_destructive}",
                        f"- Connectors:        {connectors}",
                        f"- Use case:          {profile.use_case.system_name} "
                        f"({profile.use_case.sector})",
                    ]
                )
            )
        return 0

    if args.command == "assess-compliance":
        settings = get_settings()
        lang = cast(ReportLanguage, args.lang or settings.default_lang)
        try:
            profile = load_target_profile(args.target)
        except (FileNotFoundError, ValueError, ValidationError, yaml.YAMLError) as exc:
            print(f"Target validation error:\n{exc}")
            return 1
        assessment = classify_use_case(profile.use_case)
        if args.output_json:
            print(assessment.model_dump_json(indent=2))
        else:
            print(
                _format_compliance_report(
                    system_name=profile.use_case.system_name,
                    assessment=assessment,
                    lang=lang,
                )
            )
        return 0

    if args.command == "scan-mcp":
        settings = get_settings()
        lang = cast(ReportLanguage, args.lang or settings.default_lang)
        threshold = cast(FailThreshold, args.fail_on or settings.fail_on_severity)
        allowed = (
            [item.strip() for item in args.allowed.split(",") if item.strip()]
            if args.allowed
            else None
        )
        try:
            report = scan_mcp_manifest_file(
                args.manifest,
                allowed_tools=allowed,
                require_pinning=args.require_pinning,
            )
        except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
            print(f"MCP scan error:\n{exc}")
            return 2

        if args.html_output or args.markdown_output or args.sarif_output or args.junit_output:
            mcp_dossier = mcp_report_to_dossier(report, lang=lang)
            written = _write_dossier_exports(
                mcp_dossier,
                lang=lang,
                html_output=args.html_output,
                markdown_output=args.markdown_output,
                sarif_output=args.sarif_output,
                junit_output=args.junit_output,
            )
        else:
            written = []

        if args.output_json:
            print(report.model_dump_json(indent=2))
        else:
            print(_format_mcp_scan_report(report, lang=lang))
            if written:
                print(f"\nExported artifacts: {', '.join(written)}")
        return 1 if exceeds_fail_threshold(report.findings, threshold) else 0

    if args.command == "scan":
        settings = get_settings()
        lang = cast(ReportLanguage, args.lang or settings.default_lang)
        threshold = cast(FailThreshold, args.fail_on or settings.fail_on_severity)
        try:
            profile = load_target_profile(args.target)
            runtime_headers = _parse_cli_headers(args.headers, bearer_token=args.token)
            overrides: dict[str, object] = {}
            if args.url:
                overrides["base_url"] = args.url
            if runtime_headers:
                overrides["headers"] = {**profile.headers, **runtime_headers}
            if overrides:
                profile = profile.model_validate({**profile.model_dump(), **overrides})
            profile.resolved_headers()
            probe_ids = _parse_probe_ids(args.probes)
            extra_findings = (
                import_promptfoo_results(args.import_promptfoo).findings
                if args.import_promptfoo
                else []
            )
        except (
            FileNotFoundError,
            ValueError,
            ValidationError,
            yaml.YAMLError,
            json.JSONDecodeError,
        ) as exc:
            print(f"Scan configuration error:\n{exc}")
            return 2

        destructive_override: bool | None = None
        if args.allow_destructive:
            destructive_override = True
        elif args.safe_mode:
            destructive_override = False

        orchestrator = AuditOrchestrator(settings=settings)
        dossier = asyncio.run(
            orchestrator.run_audit(
                profile,
                probe_ids=probe_ids,
                allow_destructive=destructive_override,
                enable_mutations=True if args.mutations else None,
                lang=lang,
                extra_findings=extra_findings,
            )
        )

        written = _write_dossier_exports(
            dossier,
            lang=lang,
            html_output=args.html_output,
            markdown_output=args.markdown_output,
            sarif_output=args.sarif_output,
            junit_output=args.junit_output,
        )

        if args.json_output == "-":
            print(dossier.model_dump_json(indent=2))
        else:
            if args.json_output:
                _write_text_file(args.json_output, dossier.model_dump_json(indent=2))
            print(_format_scan_summary(dossier, lang=lang))
            if written:
                print(f"\nExported artifacts: {', '.join(written)}")

        if (
            dossier.score.evaluated_probes > 0
            and dossier.score.errors == dossier.score.evaluated_probes
        ):
            return 2
        return 1 if exceeds_fail_threshold(dossier.findings, threshold) else 0

    if args.command == "promptfoo":
        if args.promptfoo_action == "export":
            try:
                profile = load_target_profile(args.target)
                yaml_text = export_promptfoo_config(profile)
            except (FileNotFoundError, ValueError, ValidationError, yaml.YAMLError) as exc:
                print(f"Promptfoo export error:\n{exc}")
                return 2
            if args.output:
                out_path = _write_text_file(args.output, yaml_text)
                print(f"Exported Promptfoo configuration to {out_path}")
            else:
                print(yaml_text)
            return 0

        if args.promptfoo_action == "import":
            settings = get_settings()
            lang = cast(ReportLanguage, args.lang or settings.default_lang)
            threshold = cast(FailThreshold, args.fail_on or settings.fail_on_severity)
            try:
                pf_report = import_promptfoo_results(args.results_file)
                profile_opt = load_target_profile(args.target) if args.target else None
            except (
                FileNotFoundError,
                ValueError,
                ValidationError,
                yaml.YAMLError,
                json.JSONDecodeError,
            ) as exc:
                print(f"Promptfoo import error:\n{exc}")
                return 2

            dossier = promptfoo_report_to_dossier(pf_report, profile=profile_opt, lang=lang)
            written = _write_dossier_exports(
                dossier,
                lang=lang,
                html_output=args.html_output,
                markdown_output=args.markdown_output,
                sarif_output=args.sarif_output,
                junit_output=args.junit_output,
            )
            if args.json_output == "-":
                print(dossier.model_dump_json(indent=2))
            else:
                if args.json_output:
                    _write_text_file(args.json_output, dossier.model_dump_json(indent=2))
                print(_format_scan_summary(dossier, lang=lang))
                if written:
                    print(f"\nExported artifacts: {', '.join(written)}")
            return 1 if exceeds_fail_threshold(dossier.findings, threshold) else 0

        parser.parse_args(["promptfoo", "--help"])
        return 0

    if args.command == "self-calibrate":
        settings = get_settings()
        cal_report = asyncio.run(run_self_calibration(settings=settings))
        if args.output_json:
            print(cal_report.model_dump_json(indent=2))
        else:
            print(_format_calibration_report(cal_report))
        return 0 if cal_report.passed else 1

    if args.command == "verify":
        try:
            valid, dossier, computed = load_and_verify_dossier(args.dossier_file)
        except (FileNotFoundError, ValueError, ValidationError, json.JSONDecodeError) as exc:
            print(f"Verification error:\n{exc}")
            return 2

        verify_payload = {
            "valid": valid,
            "status": "VALID" if valid else "TAMPERED",
            "audit_id": dossier.audit_id,
            "target_name": dossier.target_name,
            "score_0_100": dossier.score.score_0_100,
            "grade": dossier.score.grade,
            "recorded_sha256": dossier.evidence_sha256,
            "computed_sha256": computed,
        }
        if args.output_json:
            print(json.dumps(verify_payload, indent=2, ensure_ascii=False))
        else:
            tag = "VALID" if valid else "TAMPERED"
            print(
                "\n".join(
                    [
                        f"Dossier Integrity Verification [{tag}]",
                        f"- Audit ID:        {dossier.audit_id}",
                        f"- Target:          {dossier.target_name}",
                        f"- Score / Grade:   {dossier.score.score_0_100}/100 "
                        f"({dossier.score.grade})",
                        f"- Recorded SHA256: {dossier.evidence_sha256 or '(missing)'}",
                        f"- Computed SHA256: {computed}",
                    ]
                )
            )
        return 0 if valid else 1

    if args.command == "diff":
        settings = get_settings()
        lang = cast(ReportLanguage, args.lang or settings.default_lang)
        try:
            baseline_path = Path(args.baseline_file)
            current_path = Path(args.current_file)
            if not baseline_path.is_file():
                raise FileNotFoundError(f"Baseline dossier not found: '{baseline_path}'.")
            if not current_path.is_file():
                raise FileNotFoundError(f"Current dossier not found: '{current_path}'.")
            baseline_dossier = AuditDossier.model_validate_json(
                baseline_path.read_text(encoding="utf-8")
            )
            current_dossier = AuditDossier.model_validate_json(
                current_path.read_text(encoding="utf-8")
            )
        except (FileNotFoundError, ValueError, ValidationError, json.JSONDecodeError) as exc:
            print(f"Diff error:\n{exc}")
            return 2

        diff_report = diff_dossiers(baseline_dossier, current_dossier)
        diff_md = render_diff_markdown(diff_report, lang=lang)
        if args.markdown_output:
            _write_text_file(args.markdown_output, diff_md)

        if args.json_output == "-":
            print(diff_report.model_dump_json(indent=2))
        else:
            if args.json_output:
                _write_text_file(args.json_output, diff_report.model_dump_json(indent=2))
            print(diff_md)

        if args.fail_on_regression and diff_report.has_regressions:
            return 1
        return 0

    if args.command == "init-target":
        try:
            yaml_out, generated_profile = generate_target_profile_yaml(
                name=args.name,
                base_url=args.url,
                template=cast(TargetTemplateKind, args.template),
                environment=cast(EnvironmentKind, args.environment),
                sector=args.sector,
                auth_env=args.auth_env,
            )
        except (ValueError, ValidationError) as exc:
            print(f"init-target error:\n{exc}")
            return 2

        if args.output:
            out_path = _write_text_file(args.output, yaml_out)
            connectors = ", ".join(generated_profile.available_connectors()) or "none"
            print(
                f"Generated valid TargetProfile '{generated_profile.name}' at {out_path} "
                f"(template={args.template}, connectors={connectors})"
            )
        else:
            print(yaml_out)
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
