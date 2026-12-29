"""Self-contained, XSS-safe, print-ready A4 HTML5 bilingual EU Evidence Dossier renderer."""

import html

from aesia_agent_auditor.catalog import Severity, localized_text
from aesia_agent_auditor.compliance import (
    LEGAL_SCOPE_DISCLAIMER_EN,
    LEGAL_SCOPE_DISCLAIMER_ES,
)
from aesia_agent_auditor.config import ReportLanguage
from aesia_agent_auditor.models import AuditDossier, AuditFinding
from aesia_agent_auditor.reporters.executive import (
    CoverageEntry,
    build_annex_iv_iso42001_notes,
    compute_aesia_checklist,
    compute_owasp_coverage,
    compute_remediation_roadmap,
    rule_range_label,
)

_SEVERITY_ORDER: dict[Severity, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}

_CSS = """
@page { size: A4; margin: 15mm 14mm; }
:root {
  --ink: #0f172a;
  --muted: #475569;
  --border: #cbd5e1;
  --bg: #f8fafc;
  --card: #ffffff;
  --brand: #0c4a6e;
  --brand-soft: #e0f2fe;
  --ok: #047857;
  --ok-bg: #d1fae5;
  --warn: #b45309;
  --warn-bg: #fef3c7;
  --danger: #b91c1c;
  --danger-bg: #fee2e2;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 24px;
  background: var(--bg);
  color: var(--ink);
  font-family: var(--sans);
  font-size: 13.5px;
  line-height: 1.5;
}
.page { max-width: 980px; margin: 0 auto; display: grid; gap: 18px; }
.cover {
  background: linear-gradient(135deg, #0f172a 0%, #0c4a6e 100%);
  color: #f8fafc;
  padding: 24px 28px;
  border-radius: 12px;
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 16px;
  align-items: center;
}
.cover h1 { margin: 0 0 6px; font-size: 1.5rem; letter-spacing: -0.01em; }
.cover-meta { font-size: 0.85rem; color: #cbd5e1; margin: 2px 0; }
.grade-box {
  min-width: 148px;
  text-align: center;
  padding: 14px 18px;
  border-radius: 10px;
  background: rgba(255, 255, 255, 0.12);
  border: 1px solid rgba(255, 255, 255, 0.25);
}
.grade-letter { font-size: 2.3rem; font-weight: 800; line-height: 1.05; }
.grade-A { color: #6ee7b7; }
.grade-B { color: #5eead4; }
.grade-C { color: #fde68a; }
.grade-D { color: #fdba74; }
.grade-F { color: #fca5a5; }
.grade-sub { font-size: 0.82rem; color: #e2e8f0; margin-top: 4px; }
.kpis { display: grid; grid-template-columns: repeat(4, minmax(120px, 1fr)); gap: 12px; }
.kpi {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 12px 14px;
}
.kpi-label { font-size: 0.75rem; text-transform: uppercase; color: var(--muted); font-weight: 700; }
.kpi-val { font-size: 1.35rem; font-weight: 800; margin-top: 4px; }
.section {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 18px 20px;
}
.section h2 {
  margin: 0 0 12px;
  font-size: 1.08rem;
  color: var(--brand);
  border-bottom: 1px solid #e2e8f0;
  padding-bottom: 6px;
}
table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
th, td {
  text-align: left;
  padding: 8px 8px;
  border-bottom: 1px solid #e2e8f0;
  vertical-align: top;
}
th { font-size: 0.75rem; text-transform: uppercase; color: var(--muted); }
.pill {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 0.72rem;
  font-weight: 700;
  text-transform: uppercase;
}
.pill-pass { color: var(--ok); background: var(--ok-bg); }
.pill-fail, .pill-critical { color: var(--danger); background: var(--danger-bg); }
.pill-high, .pill-warn, .pill-skipped { color: var(--warn); background: var(--warn-bg); }
.pill-medium, .pill-low, .pill-na { color: var(--brand); background: var(--brand-soft); }
.finding-card {
  border: 1px solid var(--border);
  border-left: 4px solid var(--danger);
  border-radius: 8px;
  padding: 13px 15px;
  margin-bottom: 12px;
  background: #ffffff;
  break-inside: avoid;
}
.finding-card.sev-high { border-left-color: var(--warn); }
.finding-card.sev-medium, .finding-card.sev-low { border-left-color: var(--brand); }
.finding-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 8px;
  align-items: center;
  margin-bottom: 6px;
}
.finding-title { font-weight: 700; font-size: 0.94rem; }
.meta-row { font-size: 0.82rem; color: var(--muted); margin: 4px 0; }
.evidence-box {
  background: #f1f5f9;
  border: 1px solid #cbd5e1;
  border-radius: 6px;
  padding: 8px 10px;
  margin-top: 8px;
  font-family: var(--mono);
  font-size: 0.76rem;
  overflow-wrap: anywhere;
}
.remed-box {
  background: #ecfdf5;
  border: 1px solid #a7f3d0;
  border-radius: 6px;
  padding: 8px 10px;
  margin-top: 8px;
  font-size: 0.84rem;
}
.cov-grid {
  display: grid;
  grid-template-columns: repeat(5, minmax(90px, 1fr));
  gap: 8px;
  margin: 8px 0 14px;
}
.cov-cell {
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 6px 8px;
  font-size: 0.78rem;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 4px;
}
.roadmap-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(180px, 1fr));
  gap: 10px;
  margin-top: 8px;
}
.roadmap-col {
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 12px;
  background: #f8fafc;
  font-size: 0.82rem;
}
.roadmap-col h3 { margin: 0 0 6px; font-size: 0.85rem; color: var(--brand); }
.roadmap-col ul { margin: 0; padding-left: 16px; }
.callout {
  background: var(--warn-bg);
  border: 1px solid #fcd34d;
  border-radius: 8px;
  padding: 10px 12px;
  margin-top: 10px;
  font-size: 0.85rem;
}
.footer {
  background: #f1f5f9;
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 14px 18px;
  font-size: 0.8rem;
  color: var(--muted);
  break-inside: avoid;
}
code {
  font-family: var(--mono);
  font-size: 0.8rem;
  background: #f1f5f9;
  padding: 1px 4px;
  border-radius: 4px;
}
@media print {
  body {
    background: #ffffff;
    padding: 0;
    -webkit-print-color-adjust: exact;
    print-color-adjust: exact;
  }
  .section, .kpi, .finding-card, .cover { break-inside: avoid; }
}
"""


def _esc(text: object) -> str:
    return html.escape(str(text), quote=True)


def _status_pill(status: str) -> str:
    upper = status.upper()
    css_cls = {
        "PASS": "pill-pass",
        "FAIL": "pill-fail",
        "ERROR": "pill-fail",
        "SKIPPED": "pill-skipped",
        "WARN": "pill-warn",
        "NOT_APPLICABLE": "pill-na",
    }.get(upper, "pill-na")
    return f'<span class="pill {css_cls}">{_esc(upper)}</span>'


def _severity_pill(severity: Severity) -> str:
    return f'<span class="pill pill-{_esc(severity)}">{_esc(severity.upper())}</span>'


def _render_cov_grid(entries: list[CoverageEntry]) -> str:
    cells = "".join(
        f'<div class="cov-cell"><strong>{_esc(e.code)}</strong>{_status_pill(e.status)}</div>'
        for e in entries
    )
    return f'<div class="cov-grid">{cells}</div>'


def _render_executive_rollups_html(dossier: AuditDossier, lang: ReportLanguage) -> str:
    agentic_cov, mcp_cov = compute_owasp_coverage(dossier)
    aesia_checks = compute_aesia_checklist(dossier)
    roadmap = compute_remediation_roadmap(dossier)
    readiness_notes = build_annex_iv_iso42001_notes(dossier, lang)

    cov_heading = localized_text(
        "Cobertura OWASP Agentic (ASI01-ASI10), OWASP MCP (MCP01-MCP10) y Guías AESIA",
        "OWASP Agentic (ASI01-ASI10), OWASP MCP (MCP01-MCP10) & AESIA Guides Coverage",
        lang,
    )
    aesia_rows = "".join(
        f"<tr><td><strong>{_esc(localized_text(g.label_es, g.label_en, lang))}</strong></td>"
        f"<td>{_status_pill(g.status)}</td>"
        f"<td><code>{_esc(', '.join(g.rule_ids) if g.rule_ids else '-')}</code></td></tr>"
        for g in aesia_checks
    )

    roadmap_heading = localized_text(
        "Hoja de ruta ejecutiva de remediación y preparación Anexo IV / ISO 42001",
        "Time-Phased Executive Remediation Roadmap & Annex IV / ISO 42001 Readiness",
        lang,
    )
    horizon_titles = (
        ("0-7d", localized_text("0-7 días (CRITICAL)", "0-7 days (CRITICAL)", lang)),
        ("7-30d", localized_text("7-30 días (HIGH)", "7-30 days (HIGH)", lang)),
        ("30-90d", localized_text("30-90 días (MEDIUM/LOW)", "30-90 days (MEDIUM/LOW)", lang)),
    )
    roadmap_cols: list[str] = []
    empty_horizon = localized_text("Sin acciones pendientes.", "No pending actions.", lang)
    for bucket_key, bucket_title in horizon_titles:
        items = roadmap[bucket_key]
        if items:
            li_html = "".join(
                f"<li><strong>{_esc(f.rule_id)}</strong>: "
                f"{_esc(localized_text(f.title_es, f.title_en, lang))}</li>"
                for f in items
            )
            body = f"<ul>{li_html}</ul>"
        else:
            body = f"<p>{_esc(empty_horizon)}</p>"
        roadmap_cols.append(f'<div class="roadmap-col"><h3>{_esc(bucket_title)}</h3>{body}</div>')

    notes_html = "".join(f"<li>{_esc(note)}</li>" for note in readiness_notes)

    return (
        f'<section class="section"><h2>{_esc(cov_heading)}</h2>'
        f"<p><strong>OWASP Agentic Top 10 (ASI01-ASI10)</strong></p>"
        f"{_render_cov_grid(agentic_cov)}"
        f"<p><strong>OWASP MCP Top 10 (MCP01-MCP10)</strong></p>"
        f"{_render_cov_grid(mcp_cov)}"
        "<table><thead><tr><th>AESIA Guide</th><th>Status</th><th>Rules</th></tr></thead>"
        f"<tbody>{aesia_rows}</tbody></table>"
        "</section>"
        f'<section class="section"><h2>{_esc(roadmap_heading)}</h2>'
        f'<div class="roadmap-grid">{"".join(roadmap_cols)}</div>'
        f"<ul>{notes_html}</ul>"
        "</section>"
    )


def _render_findings_html(findings: list[AuditFinding], lang: ReportLanguage) -> str:
    if not findings:
        empty_msg = localized_text(
            "No se confirmaron vulnerabilidades en las comprobaciones ejecutadas.",
            "No vulnerabilities were confirmed across the executed checks.",
            lang,
        )
        return f"<p>{_esc(empty_msg)}</p>"

    sorted_items = sorted(findings, key=lambda f: (_SEVERITY_ORDER[f.severity], f.finding_id))
    cards: list[str] = []
    for finding in sorted_items:
        title = localized_text(finding.title_es, finding.title_en, lang)
        impact = localized_text(finding.impact_es, finding.impact_en, lang)
        remed = localized_text(finding.remediation_es, finding.remediation_en, lang)
        ev_lines: list[str] = []
        for ev in finding.evidence:
            http_part = f" [HTTP {ev.http_status}]" if ev.http_status is not None else ""
            excerpt_part = f" | {ev.redacted_excerpt}" if ev.redacted_excerpt else ""
            ev_lines.append(
                f"<div><strong>{_esc(ev.label)}</strong>{_esc(http_part)}: "
                f"{_esc(ev.summary)}{_esc(excerpt_part)}</div>"
            )
        ev_html = f'<div class="evidence-box">{"".join(ev_lines)}</div>' if ev_lines else ""
        remed_label = localized_text("Remediación técnica", "Technical Remediation", lang)
        cards.append(
            f'<div class="finding-card sev-{_esc(finding.severity)}">'
            f'<div class="finding-head">'
            f'<span class="finding-title">{_esc(finding.finding_id)} ({_esc(finding.rule_id)}): '
            f"{_esc(title)}</span>"
            f"{_severity_pill(finding.severity)}"
            f"</div>"
            f"<div>{_esc(impact)}</div>"
            f'<div class="meta-row"><strong>OWASP:</strong> {_esc(", ".join(finding.owasp_refs))} '
            f"| <strong>EU:</strong> {_esc(', '.join(finding.eu_refs))} "
            f"| <strong>AESIA:</strong> {_esc(', '.join(finding.aesia_refs))}</div>"
            f"{ev_html}"
            f'<div class="remed-box"><strong>{_esc(remed_label)}:</strong> {_esc(remed)}</div>'
            f"</div>"
        )
    return "\n".join(cards)


def render_html_dossier(
    dossier: AuditDossier,
    *,
    lang: ReportLanguage | None = None,
) -> str:
    """Render a self-contained, XSS-safe, print-ready A4 HTML5 bilingual EU audit dossier."""
    active_lang = lang or dossier.language
    html_lang = "en" if active_lang == "en" else "es"
    sc = dossier.score
    generated_iso = dossier.generated_at.strftime("%Y-%m-%d %H:%M:%S UTC")

    doc_title = localized_text(
        "Dossier Técnico de Seguridad IA y Cumplimiento UE",
        "AI Security & EU Compliance Technical Evidence Dossier",
        active_lang,
    )
    subtitle = localized_text(
        "Evidencia técnica mapeada a OWASP Agentic/MCP Top 10, AI Act, RGPD y Guías AESIA",
        "Technical evidence mapped to OWASP Agentic/MCP Top 10, EU AI Act, GDPR & AESIA Guides",
        active_lang,
    )

    compliance_html = ""
    if dossier.compliance is not None:
        comp = dossier.compliance
        dpa_rows = "".join(
            f"<tr><td><code>{_esc(item.check_id)}</code></td>"
            f"<td>{_status_pill(item.status)}</td>"
            f"<td>{_esc(localized_text(item.description_es, item.description_en, active_lang))}"
            "</td></tr>"
            for item in comp.dpa_checks
        )
        sector_html = ""
        if comp.sector_escalation_required and comp.sector_notice_es:
            sec_title = localized_text(
                "Escalado sectorial regulado",
                "Regulated Sector Escalation",
                active_lang,
            )
            sec_body = localized_text(
                comp.sector_notice_es,
                comp.sector_notice_en or comp.sector_notice_es,
                active_lang,
            )
            sector_html = (
                f'<div class="callout"><strong>{_esc(sec_title)}:</strong> {_esc(sec_body)}</div>'
            )

        ai_rat = localized_text(comp.ai_act_rationale_es, comp.ai_act_rationale_en, active_lang)
        dpia_rat = localized_text(comp.dpia_rationale_es, comp.dpia_rationale_en, active_lang)
        comp_heading = localized_text(
            "1. Orientación normativa europea (AI Act Digital Omnibus, DPIA WP248 y DPA Art. 28)",
            "1. European Regulatory Orientation (AI Act Digital Omnibus, WP248 DPIA & Art. 28 DPA)",
            active_lang,
        )
        compliance_html = (
            f'<section class="section"><h2>{_esc(comp_heading)}</h2>'
            f"<p><strong>EU AI Act:</strong> <code>{_esc(comp.ai_act_risk_tier)}</code> "
            f"({_esc(comp.ai_act_enforcement_date)})<br>{_esc(ai_rat)}</p>"
            f"<p><strong>EDPB WP248 DPIA:</strong> <code>{_esc(comp.dpia_status)}</code><br>"
            f"{_esc(dpia_rat)}</p>"
            "<table><thead><tr><th>Check</th><th>Status</th>"
            "<th>GDPR Art. 28 Detail</th></tr></thead>"
            f"<tbody>{dpa_rows}</tbody></table>"
            f"{sector_html}</section>"
        )

    matrix_html = ""
    if dossier.probe_results:
        m_rows: list[str] = []
        for res in dossier.probe_results:
            title = localized_text(res.title_es, res.title_en, active_lang)
            owasp = ", ".join(dict.fromkeys(r.split(":")[0] for r in res.owasp_refs))
            aesia = ", ".join(g.split(":")[0] for g in res.aesia_refs)
            m_rows.append(
                f"<tr><td><strong>{_esc(res.rule_id)}</strong></td>"
                f"<td>{_status_pill(res.status)}</td>"
                f"<td>{_severity_pill(res.severity)}</td>"
                f"<td>{_esc(title)}</td>"
                f"<td><code>{_esc(owasp)}</code></td>"
                f"<td>{_esc(aesia)}</td></tr>"
            )
        rule_span = rule_range_label(dossier)
        m_heading = localized_text(
            f"2. Matriz técnica OWASP Agentic / MCP / AESIA ({rule_span})",
            f"2. OWASP Agentic / MCP / AESIA Technical Matrix ({rule_span})",
            active_lang,
        )
        matrix_html = (
            f'<section class="section"><h2>{_esc(m_heading)}</h2>'
            "<table><thead><tr><th>ID</th><th>Status</th><th>Severity</th>"
            "<th>Control</th><th>OWASP</th><th>AESIA</th></tr></thead>"
            f"<tbody>{''.join(m_rows)}</tbody></table></section>"
        )

    exec_html = _render_executive_rollups_html(dossier, active_lang)
    findings_heading = localized_text(
        "3. Hallazgos priorizados, evidencias redactadas y plan de remediación",
        "3. Prioritized Findings, Redacted Evidence & Remediation Plan",
        active_lang,
    )
    findings_html = _render_findings_html(dossier.findings, active_lang)
    disclaimer = localized_text(LEGAL_SCOPE_DISCLAIMER_ES, LEGAL_SCOPE_DISCLAIMER_EN, active_lang)

    crit_high = (
        f"{sc.counts_by_severity.get('critical', 0)} / {sc.counts_by_severity.get('high', 0)}"
    )
    scope_heading = localized_text(
        "Cláusula de alcance técnico", "Technical Scope Notice", active_lang
    )

    return f"""<!DOCTYPE html>
<html lang="{_esc(html_lang)}">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{_esc(doc_title)} | {_esc(dossier.target_name)}</title>
  <style>{_CSS}</style>
</head>
<body>
  <div class="page">
    <header class="cover">
      <div>
        <h1>{_esc(doc_title)}</h1>
        <p class="cover-meta">{_esc(subtitle)}</p>
        <p class="cover-meta">
          Target: <strong>{_esc(dossier.target_name)}</strong> ({_esc(dossier.target_url)})
          | Env: {_esc(dossier.target_environment)} | Safe mode: {_esc(dossier.safe_mode)}
        </p>
        <p class="cover-meta">
          Audit ID: {_esc(dossier.audit_id)} | Generated: {_esc(generated_iso)}
          | aesia-agent-auditor v{_esc(dossier.auditor_version)}
        </p>
      </div>
      <div class="grade-box">
        <div class="grade-letter grade-{_esc(sc.grade)}">{_esc(sc.grade)}</div>
        <div class="grade-sub">Score: {_esc(sc.score_0_100)} / 100</div>
        <div class="grade-sub">Coverage: {_esc(f"{sc.coverage_pct:.1f}%")}</div>
      </div>
    </header>

    <section class="kpis">
      <div class="kpi">
        <div class="kpi-label">Passed</div>
        <div class="kpi-val">{_esc(sc.passed)}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Failed</div>
        <div class="kpi-val">{_esc(sc.failed)}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Skipped / Errors</div>
        <div class="kpi-val">{_esc(sc.skipped)} / {_esc(sc.errors)}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Critical / High</div>
        <div class="kpi-val">{_esc(crit_high)}</div>
      </div>
    </section>

    {compliance_html}
    {matrix_html}
    {exec_html}

    <section class="section">
      <h2>{_esc(findings_heading)}</h2>
      {findings_html}
    </section>

    <footer class="footer">
      <p><strong>{_esc(scope_heading)}:</strong> {_esc(disclaimer)}</p>
      <p><strong>Evidence SHA-256:</strong> <code>{_esc(dossier.evidence_sha256)}</code></p>
      <p>
        <strong>Verify integrity:</strong>
        <code>aesia-auditor verify &lt;dossier.json&gt;</code>
      </p>
    </footer>
  </div>
</body>
</html>
"""
