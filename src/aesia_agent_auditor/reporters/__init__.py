"""Commercial report exporters: bilingual Markdown, HTML5 A4, SARIF 2.1.0, and JUnit XML."""

from aesia_agent_auditor.reporters.executive import (
    AesiaGuideStatus,
    CoverageEntry,
    build_annex_iv_iso42001_notes,
    compute_aesia_checklist,
    compute_owasp_coverage,
    compute_remediation_roadmap,
    rule_range_label,
)
from aesia_agent_auditor.reporters.html_dossier import render_html_dossier
from aesia_agent_auditor.reporters.junit import render_junit_xml
from aesia_agent_auditor.reporters.markdown_report import (
    mcp_report_to_dossier,
    render_markdown_report,
)
from aesia_agent_auditor.reporters.sarif import render_sarif_dict, render_sarif_json

__all__ = [
    "AesiaGuideStatus",
    "CoverageEntry",
    "build_annex_iv_iso42001_notes",
    "compute_aesia_checklist",
    "compute_owasp_coverage",
    "compute_remediation_roadmap",
    "mcp_report_to_dossier",
    "render_html_dossier",
    "render_junit_xml",
    "render_markdown_report",
    "render_sarif_dict",
    "render_sarif_json",
    "rule_range_label",
]
