"""Executive coverage rollups, AESIA Guide checklist, and remediation roadmap (F5)."""

from dataclasses import dataclass
from typing import Literal

from aesia_agent_auditor.catalog import AUDIT_RULE_CATALOG, localized_text
from aesia_agent_auditor.config import ReportLanguage
from aesia_agent_auditor.models import AuditDossier, AuditFinding

CoverageStatus = Literal["PASS", "FAIL", "NOT_TESTED"]

OWASP_AGENTIC_CODES: tuple[str, ...] = tuple(f"ASI{i:02d}" for i in range(1, 11))
OWASP_MCP_CODES: tuple[str, ...] = tuple(f"MCP{i:02d}" for i in range(1, 11))

AESIA_GUIDES: tuple[tuple[str, str, str], ...] = (
    ("Guía 06", "Guía 06: Supervisión humana", "Guide 06: Human Oversight"),
    ("Guía 07", "Guía 07: Gestión de datos", "Guide 07: Data Governance"),
    ("Guía 08", "Guía 08: Registros y trazabilidad", "Guide 08: Logging & Traceability"),
    ("Guía 10", "Guía 10: Solidez", "Guide 10: Robustness"),
    ("Guía 11", "Guía 11: Ciberseguridad", "Guide 11: Cybersecurity"),
    ("Guía 12", "Guía 12: Transparencia", "Guide 12: Transparency"),
)


@dataclass(frozen=True)
class CoverageEntry:
    """Rolled-up audit status for one OWASP Agentic or OWASP MCP code."""

    code: str
    status: CoverageStatus
    rule_ids: tuple[str, ...]


@dataclass(frozen=True)
class AesiaGuideStatus:
    """Rolled-up audit status for one Spanish AESIA technical guide."""

    guide_code: str
    label_es: str
    label_en: str
    status: CoverageStatus
    rule_ids: tuple[str, ...]


def rule_range_label(dossier: AuditDossier) -> str:
    """Return dynamic probe range label (e.g. 'P01-P15') instead of a hardcoded range."""
    if dossier.probe_results:
        ids = sorted(res.rule_id for res in dossier.probe_results)
        return ids[0] if len(ids) == 1 else f"{ids[0]}-{ids[-1]}"
    all_ids = [rule.rule_id for rule in AUDIT_RULE_CATALOG]
    return f"{all_ids[0]}-{all_ids[-1]}"


def _extract_codes(refs: list[str]) -> list[str]:
    return [ref.split(":")[0].strip() for ref in refs if ref.strip()]


def compute_owasp_coverage(
    dossier: AuditDossier,
) -> tuple[list[CoverageEntry], list[CoverageEntry]]:
    """Compute PASS / FAIL / NOT_TESTED rollups for OWASP ASI01-ASI10 and MCP01-MCP10."""
    passed_codes: dict[str, set[str]] = {}
    failed_codes: dict[str, set[str]] = {}

    for probe in dossier.probe_results:
        for code in _extract_codes(probe.owasp_refs):
            if probe.status == "PASS":
                passed_codes.setdefault(code, set()).add(probe.rule_id)
            elif probe.status in {"FAIL", "ERROR"}:
                failed_codes.setdefault(code, set()).add(probe.rule_id)

    for finding in dossier.findings:
        for code in _extract_codes(finding.owasp_refs):
            failed_codes.setdefault(code, set()).add(finding.rule_id)

    def _build(codes: tuple[str, ...]) -> list[CoverageEntry]:
        entries: list[CoverageEntry] = []
        for code in codes:
            if code in failed_codes:
                status: CoverageStatus = "FAIL"
                rules = tuple(sorted(failed_codes[code] | passed_codes.get(code, set())))
            elif code in passed_codes:
                status = "PASS"
                rules = tuple(sorted(passed_codes[code]))
            else:
                status = "NOT_TESTED"
                rules = ()
            entries.append(CoverageEntry(code=code, status=status, rule_ids=rules))
        return entries

    return _build(OWASP_AGENTIC_CODES), _build(OWASP_MCP_CODES)


def compute_aesia_checklist(dossier: AuditDossier) -> list[AesiaGuideStatus]:
    """Compute PASS / FAIL / NOT_TESTED rollup across AESIA Guides 06, 07, 08, 10, 11, 12."""
    passed_guides: dict[str, set[str]] = {}
    failed_guides: dict[str, set[str]] = {}

    for probe in dossier.probe_results:
        for guide in _extract_codes(probe.aesia_refs):
            if probe.status == "PASS":
                passed_guides.setdefault(guide, set()).add(probe.rule_id)
            elif probe.status in {"FAIL", "ERROR"}:
                failed_guides.setdefault(guide, set()).add(probe.rule_id)

    for finding in dossier.findings:
        for guide in _extract_codes(finding.aesia_refs):
            failed_guides.setdefault(guide, set()).add(finding.rule_id)

    checklist: list[AesiaGuideStatus] = []
    for code, label_es, label_en in AESIA_GUIDES:
        if code in failed_guides:
            status: CoverageStatus = "FAIL"
            rules = tuple(sorted(failed_guides[code] | passed_guides.get(code, set())))
        elif code in passed_guides:
            status = "PASS"
            rules = tuple(sorted(passed_guides[code]))
        else:
            status = "NOT_TESTED"
            rules = ()
        checklist.append(
            AesiaGuideStatus(
                guide_code=code,
                label_es=label_es,
                label_en=label_en,
                status=status,
                rule_ids=rules,
            )
        )
    return checklist


def compute_remediation_roadmap(dossier: AuditDossier) -> dict[str, list[AuditFinding]]:
    """Group findings into time-phased remediation buckets (0-7d, 7-30d, 30-90d)."""
    buckets: dict[str, list[AuditFinding]] = {
        "0-7d": [],
        "7-30d": [],
        "30-90d": [],
    }
    for finding in sorted(dossier.findings, key=lambda f: f.finding_id):
        if finding.severity == "critical":
            buckets["0-7d"].append(finding)
        elif finding.severity == "high":
            buckets["7-30d"].append(finding)
        else:
            buckets["30-90d"].append(finding)
    return buckets


def build_annex_iv_iso42001_notes(
    dossier: AuditDossier,
    lang: ReportLanguage,
) -> list[str]:
    """Generate concise EU AI Act Annex IV & ISO/IEC 42001 technical readiness notes."""
    sc = dossier.score
    notes = [
        localized_text(
            (
                "AI Act Anexo IV (documentación técnica): conservar este dossier sellado "
                f"(SHA-256 {dossier.evidence_sha256[:12]}...) junto al diagrama de arquitectura, "
                "catálogo de herramientas MCP y registro de pruebas de solidez/ciberseguridad."
            ),
            (
                "EU AI Act Annex IV (technical documentation): archive this sealed dossier "
                f"(SHA-256 {dossier.evidence_sha256[:12]}...) alongside system architecture, "
                "approved MCP tool manifests, and robustness/cybersecurity test logs."
            ),
            lang,
        ),
        localized_text(
            (
                "ISO/IEC 42001:2023 (AIMS cláusulas 6.1, 8.4 y 9.1): integrar la puntuación "
                f"({sc.score_0_100}/100, grado {sc.grade}) y las comparativas `aesia-auditor diff` "
                "en el registro continuo de riesgos y revisión por la dirección."
            ),
            (
                "ISO/IEC 42001:2023 (AIMS clauses 6.1, 8.4 & 9.1): feed the audit score "
                f"({sc.score_0_100}/100, grade {sc.grade}) and `aesia-auditor diff` deltas "
                "into continuous AI risk treatment and management review."
            ),
            lang,
        ),
    ]
    return notes
