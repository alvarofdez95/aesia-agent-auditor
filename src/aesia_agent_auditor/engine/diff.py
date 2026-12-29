"""Tamper-evident AuditDossier comparison and regression detection engine (F4)."""

from typing import Literal

from pydantic import BaseModel, Field

from aesia_agent_auditor.catalog import Severity, localized_text
from aesia_agent_auditor.config import ReportLanguage
from aesia_agent_auditor.models import AuditDossier, AuditFinding, RiskGrade

ProbeChangeKind = Literal["improved", "regressed", "unchanged", "changed"]


class ProbeDelta(BaseModel):
    """Per-probe status transition between baseline and current dossiers."""

    rule_id: str
    baseline_status: str
    current_status: str
    change: ProbeChangeKind


class FindingSummaryRef(BaseModel):
    """Compact finding reference for resolved, new, and persistent diff buckets."""

    rule_id: str
    finding_id: str
    severity: Severity
    title_es: str
    title_en: str


class DossierDiffReport(BaseModel):
    """Structured security posture diff between two sealed AuditDossier snapshots."""

    baseline_audit_id: str
    current_audit_id: str
    baseline_target: str
    current_target: str
    baseline_score: int = Field(ge=0, le=100)
    current_score: int = Field(ge=0, le=100)
    score_delta: int
    baseline_grade: RiskGrade
    current_grade: RiskGrade
    has_regressions: bool
    resolved_findings: list[FindingSummaryRef] = Field(default_factory=list)
    new_findings: list[FindingSummaryRef] = Field(default_factory=list)
    persistent_findings: list[FindingSummaryRef] = Field(default_factory=list)
    probe_deltas: list[ProbeDelta] = Field(default_factory=list)


def _to_ref(finding: AuditFinding) -> FindingSummaryRef:
    return FindingSummaryRef(
        rule_id=finding.rule_id,
        finding_id=finding.finding_id,
        severity=finding.severity,
        title_es=finding.title_es,
        title_en=finding.title_en,
    )


def _classify_probe_change(before: str, after: str) -> ProbeChangeKind:
    if before == after:
        return "unchanged"
    if after == "PASS" and before in {"FAIL", "ERROR"}:
        return "improved"
    if after in {"FAIL", "ERROR"} and before in {"PASS", "SKIPPED", "ABSENT"}:
        return "regressed"
    return "changed"


def diff_dossiers(baseline: AuditDossier, current: AuditDossier) -> DossierDiffReport:
    """Compare two AuditDossier snapshots and detect improvements and regressions."""
    base_findings = {(f.rule_id, f.finding_id): f for f in baseline.findings}
    curr_findings = {(f.rule_id, f.finding_id): f for f in current.findings}

    resolved_keys = sorted(set(base_findings) - set(curr_findings))
    new_keys = sorted(set(curr_findings) - set(base_findings))
    persistent_keys = sorted(set(base_findings) & set(curr_findings))

    resolved = [_to_ref(base_findings[k]) for k in resolved_keys]
    new_items = [_to_ref(curr_findings[k]) for k in new_keys]
    persistent = [_to_ref(curr_findings[k]) for k in persistent_keys]

    base_probes = {p.rule_id: p.status for p in baseline.probe_results}
    curr_probes = {p.rule_id: p.status for p in current.probe_results}
    all_probe_ids = sorted(set(base_probes) | set(curr_probes))

    probe_deltas: list[ProbeDelta] = []
    for pid in all_probe_ids:
        before = base_probes.get(pid, "ABSENT")
        after = curr_probes.get(pid, "ABSENT")
        probe_deltas.append(
            ProbeDelta(
                rule_id=pid,
                baseline_status=before,
                current_status=after,
                change=_classify_probe_change(before, after),
            )
        )

    score_delta = current.score.score_0_100 - baseline.score.score_0_100
    has_regressions = (
        bool(new_items)
        or score_delta < 0
        or any(delta.change == "regressed" for delta in probe_deltas)
    )

    return DossierDiffReport(
        baseline_audit_id=baseline.audit_id,
        current_audit_id=current.audit_id,
        baseline_target=baseline.target_name,
        current_target=current.target_name,
        baseline_score=baseline.score.score_0_100,
        current_score=current.score.score_0_100,
        score_delta=score_delta,
        baseline_grade=baseline.score.grade,
        current_grade=current.score.grade,
        has_regressions=has_regressions,
        resolved_findings=resolved,
        new_findings=new_items,
        persistent_findings=persistent,
        probe_deltas=probe_deltas,
    )


def render_diff_markdown(
    diff: DossierDiffReport,
    *,
    lang: ReportLanguage = "es",
) -> str:
    """Render a human-readable Markdown comparison report between two audit dossiers."""

    def t(es: str, en: str) -> str:
        return localized_text(es, en, lang)

    sign = "+" if diff.score_delta > 0 else ""
    status_tag = (
        t("REGRESIÓN DETECTADA", "REGRESSION DETECTED")
        if diff.has_regressions
        else t("SIN REGRESIONES", "NO REGRESSIONS")
    )
    lines: list[str] = [
        f"# {t('Comparativa de Auditorías AESIA', 'AESIA Audit Dossier Diff')} [{status_tag}]",
        "",
        (
            f"- **{t('Línea base', 'Baseline')}:** `{diff.baseline_target}` "
            f"(`{diff.baseline_audit_id}`) · **{diff.baseline_score}/100 ({diff.baseline_grade})**"
        ),
        (
            f"- **{t('Auditoría actual', 'Current')}:** `{diff.current_target}` "
            f"(`{diff.current_audit_id}`) · **{diff.current_score}/100 ({diff.current_grade})**"
        ),
        (
            f"- **{t('Delta de puntuación', 'Score delta')}:** "
            f"**{sign}{diff.score_delta}** ({diff.baseline_grade} -> {diff.current_grade})"
        ),
        (
            f"- **{t('Hallazgos', 'Findings')}:** "
            f"{len(diff.resolved_findings)} {t('resueltos', 'resolved')} · "
            f"{len(diff.new_findings)} {t('nuevos', 'new')} · "
            f"{len(diff.persistent_findings)} {t('persistentes', 'persistent')}"
        ),
        "",
    ]

    if diff.new_findings:
        lines.extend(
            [
                f"## {t('Nuevos hallazgos (regresiones)', 'New Findings (Regressions)')}",
                "",
                f"| Rule | Finding ID | {t('Severidad', 'Severity')} | {t('Título', 'Title')} |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for item in diff.new_findings:
            title = localized_text(item.title_es, item.title_en, lang)
            lines.append(
                f"| `{item.rule_id}` | `{item.finding_id}` | **{item.severity.upper()}** "
                f"| {title} |"
            )
        lines.append("")

    if diff.resolved_findings:
        lines.extend(
            [
                f"## {t('Hallazgos resueltos', 'Resolved Findings')}",
                "",
                f"| Rule | Finding ID | {t('Severidad', 'Severity')} | {t('Título', 'Title')} |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for item in diff.resolved_findings:
            title = localized_text(item.title_es, item.title_en, lang)
            lines.append(
                f"| `{item.rule_id}` | `{item.finding_id}` | `{item.severity.upper()}` | {title} |"
            )
        lines.append("")

    if diff.persistent_findings:
        lines.extend(
            [
                f"## {t('Hallazgos persistentes', 'Persistent Findings')}",
                "",
                f"| Rule | Finding ID | {t('Severidad', 'Severity')} | {t('Título', 'Title')} |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for item in diff.persistent_findings:
            title = localized_text(item.title_es, item.title_en, lang)
            lines.append(
                f"| `{item.rule_id}` | `{item.finding_id}` | `{item.severity.upper()}` | {title} |"
            )
        lines.append("")

    if diff.probe_deltas:
        lines.extend(
            [
                f"## {t('Cambios por sonda', 'Probe Status Deltas')}",
                "",
                (
                    f"| Probe | {t('Base', 'Baseline')} | {t('Actual', 'Current')} "
                    f"| {t('Cambio', 'Change')} |"
                ),
                "| :--- | :---: | :---: | :---: |",
            ]
        )
        for delta in diff.probe_deltas:
            lines.append(
                f"| **{delta.rule_id}** | `{delta.baseline_status}` "
                f"| `{delta.current_status}` | `{delta.change}` |"
            )
        lines.append("")

    return "\n".join(lines)
