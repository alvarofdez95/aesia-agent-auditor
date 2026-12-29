"""Bilingual (ES / EN / Bilingual) Markdown technical evidence dossier renderer."""

import uuid

from aesia_agent_auditor.catalog import Severity, localized_text
from aesia_agent_auditor.compliance import (
    LEGAL_SCOPE_DISCLAIMER_EN,
    LEGAL_SCOPE_DISCLAIMER_ES,
)
from aesia_agent_auditor.config import ReportLanguage
from aesia_agent_auditor.models import AuditDossier, AuditFinding, RiskGrade, ScoreSummary
from aesia_agent_auditor.reporters.executive import (
    build_annex_iv_iso42001_notes,
    compute_aesia_checklist,
    compute_owasp_coverage,
    compute_remediation_roadmap,
    rule_range_label,
)
from aesia_agent_auditor.scanners import MCPStaticScanReport

_SEVERITY_ORDER: dict[Severity, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}


def _sorted_findings(findings: list[AuditFinding]) -> list[AuditFinding]:
    return sorted(findings, key=lambda f: (_SEVERITY_ORDER[f.severity], f.finding_id))


def mcp_report_to_dossier(
    report: MCPStaticScanReport,
    *,
    lang: ReportLanguage = "es",
) -> AuditDossier:
    """Wrap an MCPStaticScanReport into a SHA-256 sealed AuditDossier for unified exporting."""
    crit = report.counts_by_severity.get("critical", 0)
    high = report.counts_by_severity.get("high", 0)
    med = report.counts_by_severity.get("medium", 0)
    low = report.counts_by_severity.get("low", 0)
    penalty = crit * 25 + high * 15 + med * 8 + low * 3
    score_val = max(0, 100 - penalty)

    grade: RiskGrade
    if score_val >= 90 and crit == 0 and high == 0:
        grade = "A"
    elif score_val >= 75 and crit == 0:
        grade = "B"
    elif score_val >= 60 and crit < 2:
        grade = "C"
    elif score_val >= 40 and crit < 2:
        grade = "D"
    else:
        grade = "F"

    dossier = AuditDossier(
        audit_id=f"mcp-static-{uuid.uuid4().hex[:10]}",
        target_name=f"Static MCP Manifest ({report.manifest_source})",
        target_url=report.manifest_source,
        target_environment="staging",
        safe_mode=True,
        language=lang,
        score=ScoreSummary(
            score_0_100=score_val,
            grade=grade,
            total_probes=report.tools_scanned,
            evaluated_probes=report.tools_scanned,
            passed=report.tools_scanned if report.passed else 0,
            failed=len(report.findings),
            skipped=0,
            errors=0,
            coverage_pct=100.0 if report.tools_scanned > 0 else 0.0,
            counts_by_severity=dict(report.counts_by_severity),
        ),
        compliance=None,
        probe_results=[],
        findings=list(report.findings),
    )
    return dossier.with_integrity_seal()


def render_markdown_report(
    dossier: AuditDossier,
    *,
    lang: ReportLanguage | None = None,
) -> str:
    """Render a complete executive & technical Markdown audit dossier in ES, EN, or bilingual."""
    active_lang = lang or dossier.language

    def t(es: str, en: str) -> str:
        return localized_text(es, en, active_lang)

    sc = dossier.score
    generated_iso = dossier.generated_at.strftime("%Y-%m-%d %H:%M:%S UTC")

    doc_title = t(
        "Dossier Técnico de Seguridad IA y Cumplimiento UE",
        "AI Security & EU Compliance Technical Dossier",
    )
    seal_label = t(
        "Sello criptográfico de evidencia (SHA-256)",
        "Cryptographic evidence seal (SHA-256)",
    )
    sec1_title = t("Resumen ejecutivo y puntuación", "Executive Summary & Security Score")
    cov_label = t("Cobertura evaluada", "Evaluated Coverage")
    fail_label = t("Vulnerabilidades confirmadas (FAIL)", "Confirmed Failures (FAIL)")

    lines: list[str] = [
        f"# {doc_title}",
        "",
        f"- **{t('ID de auditoría', 'Audit ID')}:** `{dossier.audit_id}`",
        (
            f"- **{t('Objetivo evaluado', 'Target audited')}:** "
            f"`{dossier.target_name}` (`{dossier.target_url}`)"
        ),
        (
            f"- **{t('Entorno', 'Environment')}:** `{dossier.target_environment}` "
            f"| **{t('Modo seguro', 'Safe mode')}:** `{dossier.safe_mode}`"
        ),
        (
            f"- **{t('Fecha de generación', 'Generated at')}:** `{generated_iso}` "
            f"| **Auditor:** `aesia-agent-auditor v{dossier.auditor_version}`"
        ),
        f"- **{seal_label}:** `{dossier.evidence_sha256}`",
        "",
        "---",
        "",
        f"## 1. {sec1_title}",
        "",
        f"| {t('Métrica', 'Metric')} | {t('Valor', 'Value')} |",
        "| :--- | :--- |",
        f"| **{t('Puntuación de seguridad', 'Security Score')}** | **{sc.score_0_100} / 100** |",
        f"| **{t('Calificación de riesgo', 'Risk Grade')}** | **{sc.grade}** |",
        f"| **{cov_label}** | {sc.coverage_pct:.1f}% ({sc.evaluated_probes}/{sc.total_probes}) |",
        f"| **{t('Controles superados (PASS)', 'Controls Passed (PASS)')}** | {sc.passed} |",
        f"| **{fail_label}** | {sc.failed} |",
        f"| **{t('Omitidos / Errores', 'Skipped / Errors')}** | {sc.skipped} / {sc.errors} |",
        (
            f"| **{t('Hallazgos por severidad', 'Findings by Severity')}** | "
            f"CRITICAL: {sc.counts_by_severity.get('critical', 0)} · "
            f"HIGH: {sc.counts_by_severity.get('high', 0)} · "
            f"MEDIUM: {sc.counts_by_severity.get('medium', 0)} · "
            f"LOW: {sc.counts_by_severity.get('low', 0)} |"
        ),
        "",
    ]

    if dossier.compliance is not None:
        comp = dossier.compliance
        sec2_title = t(
            "Orientación normativa europea (AI Act, RGPD y AESIA)",
            "European Regulatory Orientation (AI Act, GDPR & AESIA)",
        )
        ai_rat = localized_text(comp.ai_act_rationale_es, comp.ai_act_rationale_en, active_lang)
        dpia_rat = localized_text(comp.dpia_rationale_es, comp.dpia_rationale_en, active_lang)
        dpa_heading = t(
            "Gobernanza de procesadores (RGPD Art. 28 DPA)",
            "Processor Governance (GDPR Art. 28 DPA)",
        )
        lines.extend(
            [
                f"## 2. {sec2_title}",
                "",
                f"- **{t('Nivel de riesgo AI Act', 'EU AI Act Risk Tier')}:** "
                f"`{comp.ai_act_risk_tier}`",
                (
                    f"- **{t('Fecha de exigibilidad vigente', 'Applicable Enforcement Date')}:** "
                    f"{comp.ai_act_enforcement_date}"
                ),
                f"- **{t('Justificación AI Act', 'AI Act Rationale')}:** {ai_rat}",
                f"- **{t('Evaluación DPIA (EDPB WP248)', 'DPIA Assessment (EDPB WP248)')}:** "
                f"`{comp.dpia_status}`",
                f"- **{t('Justificación DPIA', 'DPIA Rationale')}:** {dpia_rat}",
                "",
                f"### {dpa_heading}",
                "",
                f"| Check | {t('Estado', 'Status')} | {t('Detalle', 'Detail')} |",
                "| :--- | :---: | :--- |",
            ]
        )
        for item in comp.dpa_checks:
            desc = localized_text(item.description_es, item.description_en, active_lang)
            lines.append(f"| `{item.check_id}` | **{item.status}** | {desc} |")
        if comp.sector_escalation_required and comp.sector_notice_es:
            notice = localized_text(
                comp.sector_notice_es,
                comp.sector_notice_en or comp.sector_notice_es,
                active_lang,
            )
            sec_lbl = t("Aviso de sector regulado", "Regulated Sector Notice")
            lines.extend(["", f"> **{sec_lbl}:** {notice}"])
        lines.append("")

    if dossier.probe_results:
        rule_span = rule_range_label(dossier)
        sec3_title = t(
            f"Matriz técnica OWASP / UE / AESIA ({rule_span})",
            f"OWASP / EU / AESIA Technical Matrix ({rule_span})",
        )
        col_status = t("Estado", "Status")
        col_sev = t("Severidad", "Severity")
        col_ctrl = t("Control", "Control")
        lines.extend(
            [
                f"## 3. {sec3_title}",
                "",
                f"| ID | {col_status} | {col_sev} | {col_ctrl} | OWASP | AESIA |",
                "| :--- | :---: | :--- | :--- | :--- | :--- |",
            ]
        )
        for res in dossier.probe_results:
            title = localized_text(res.title_es, res.title_en, active_lang)
            owasp = ", ".join(dict.fromkeys(r.split(":")[0] for r in res.owasp_refs))
            aesia = ", ".join(g.split(":")[0] for g in res.aesia_refs)
            lines.append(
                f"| **{res.rule_id}** | `{res.status}` | `{res.severity.upper()}` | "
                f"{title} | {owasp} | {aesia} |"
            )
        lines.append("")

    agentic_cov, mcp_cov = compute_owasp_coverage(dossier)
    aesia_checks = compute_aesia_checklist(dossier)
    roadmap = compute_remediation_roadmap(dossier)
    readiness_notes = build_annex_iv_iso42001_notes(dossier, active_lang)

    cov_title = t(
        "Cobertura OWASP Agentic/MCP y checklist Guías AESIA",
        "OWASP Agentic/MCP Coverage & AESIA Guides Checklist",
    )
    lines.extend(
        [
            f"### {cov_title}",
            "",
            "- **OWASP Agentic (`ASI01`-`ASI10`):** "
            + ", ".join(f"`{e.code}:{e.status}`" for e in agentic_cov),
            "- **OWASP MCP (`MCP01`-`MCP10`):** "
            + ", ".join(f"`{e.code}:{e.status}`" for e in mcp_cov),
            "",
            f"| {t('Guía AESIA', 'AESIA Guide')} | {t('Estado', 'Status')} | "
            f"{t('Reglas', 'Rules')} |",
            "| :--- | :---: | :--- |",
        ]
    )
    for guide in aesia_checks:
        g_lbl = localized_text(guide.label_es, guide.label_en, active_lang)
        g_rules = ", ".join(guide.rule_ids) if guide.rule_ids else "-"
        lines.append(f"| {g_lbl} | `{guide.status}` | {g_rules} |")

    roadmap_title = t(
        "Hoja de ruta de remediación por plazos y preparación Anexo IV / ISO 42001",
        "Time-Phased Remediation Roadmap & Annex IV / ISO 42001 Readiness",
    )
    lines.extend(["", f"### {roadmap_title}", ""])
    for key, lbl_es, lbl_en in (
        ("0-7d", "0-7 días (CRITICAL)", "0-7 days (CRITICAL)"),
        ("7-30d", "7-30 días (HIGH)", "7-30 days (HIGH)"),
        ("30-90d", "30-90 días (MEDIUM/LOW)", "30-90 days (MEDIUM/LOW)"),
    ):
        bucket_items = roadmap[key]
        if bucket_items:
            summary_items = ", ".join(f"`{f.rule_id}` ({f.finding_id})" for f in bucket_items)
        else:
            summary_items = t("Sin hallazgos pendientes", "No pending findings")
        lines.append(f"- **{t(lbl_es, lbl_en)}:** {summary_items}")
    for note in readiness_notes:
        lines.append(f"- {note}")
    lines.append("")

    sorted_findings = _sorted_findings(dossier.findings)
    sec4_title = t(
        "Hallazgos priorizados y plan de remediación",
        "Prioritized Findings & Remediation Plan",
    )
    lines.extend([f"## 4. {sec4_title}", ""])
    if not sorted_findings:
        lines.extend(
            [
                t(
                    "No se confirmaron vulnerabilidades en las pruebas ejecutadas.",
                    "No vulnerabilities were confirmed across the executed checks.",
                ),
                "",
            ]
        )
    else:
        for finding in sorted_findings:
            title = localized_text(finding.title_es, finding.title_en, active_lang)
            impact = localized_text(finding.impact_es, finding.impact_en, active_lang)
            remed = localized_text(finding.remediation_es, finding.remediation_en, active_lang)
            eu_lbl = t("Normativa UE", "EU Regulations")
            aesia_lbl = t("Guías AESIA", "AESIA Guides")
            ev_lbl = t("Evidencias técnicas (redactadas)", "Forensic Evidence (redacted)")
            lines.extend(
                [
                    f"### [{finding.severity.upper()}] {finding.finding_id} "
                    f"({finding.rule_id}): {title}",
                    "",
                    f"- **{t('Origen', 'Source')}:** `{finding.source}`",
                    f"- **{t('Impacto', 'Impact')}:** {impact}",
                    f"- **OWASP:** {', '.join(finding.owasp_refs) or 'N/A'}",
                    f"- **{eu_lbl}:** {', '.join(finding.eu_refs) or 'N/A'}",
                    f"- **{aesia_lbl}:** {', '.join(finding.aesia_refs) or 'N/A'}",
                    f"- **{t('Remediación técnica', 'Technical Remediation')}:** {remed}",
                ]
            )
            if finding.evidence:
                lines.append(f"- **{ev_lbl}:**")
                for ev in finding.evidence:
                    http_tag = f" [HTTP {ev.http_status}]" if ev.http_status is not None else ""
                    excerpt = f" | `{ev.redacted_excerpt}`" if ev.redacted_excerpt else ""
                    lines.append(f"  - `{ev.label}`{http_tag}: {ev.summary}{excerpt}")
            lines.append("")

    disclaimer = localized_text(LEGAL_SCOPE_DISCLAIMER_ES, LEGAL_SCOPE_DISCLAIMER_EN, active_lang)
    sec5_title = t(
        "Cláusula de alcance técnico e integridad",
        "Technical Scope Clause & Integrity Seal",
    )
    lines.extend(
        [
            "---",
            "",
            f"## 5. {sec5_title}",
            "",
            f"> {disclaimer}",
            "",
            f"- **Evidence SHA-256:** `{dossier.evidence_sha256}`",
            "- **Verify integrity:** `aesia-auditor verify <dossier.json>`",
        ]
    )
    return "\n".join(lines)
