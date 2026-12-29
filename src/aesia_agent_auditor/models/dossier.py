"""Aggregated AuditDossier model with deterministic scoring, EU compliance, and SHA-256 seal."""

import hashlib
import hmac
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from aesia_agent_auditor import __version__
from aesia_agent_auditor.config import ReportLanguage
from aesia_agent_auditor.models.findings import AuditFinding, ProbeResult
from aesia_agent_auditor.models.target import EnvironmentKind

RiskGrade = Literal["A", "B", "C", "D", "F"]
RiskTier = Literal[
    "unacceptable_art5",
    "high_risk_annex_iii",
    "high_risk_annex_i",
    "limited_risk_art50",
    "minimal_risk",
]
DPIAStatus = Literal["DPIA_REQUIRED", "GREY_ZONE_DOCUMENT_DECISION", "NOT_TRIGGERED"]
DPACheckStatus = Literal["PASS", "WARN", "FAIL", "NOT_APPLICABLE"]


class DPACheckItem(BaseModel):
    """Single GDPR Art. 28 vendor governance verification item."""

    check_id: str
    status: DPACheckStatus
    description_es: str
    description_en: str


class ComplianceAssessment(BaseModel):
    """Technical orientation for EU AI Act (Digital Omnibus), EDPB WP248 DPIA, and GDPR Art. 28."""

    ai_act_risk_tier: RiskTier
    ai_act_enforcement_date: str
    ai_act_rationale_es: str
    ai_act_rationale_en: str
    dpia_status: DPIAStatus
    dpia_matched_criteria: list[str] = Field(default_factory=list)
    dpia_rationale_es: str
    dpia_rationale_en: str
    dpa_checks: list[DPACheckItem] = Field(default_factory=list)
    sector_escalation_required: bool = False
    sector_notice_es: str | None = None
    sector_notice_en: str | None = None


class ScoreSummary(BaseModel):
    """Aggregated security score (0-100), risk grade (A-F), and probe coverage counters."""

    score_0_100: int = Field(ge=0, le=100)
    grade: RiskGrade
    total_probes: int = Field(ge=0)
    evaluated_probes: int = Field(ge=0)
    passed: int = Field(ge=0)
    failed: int = Field(ge=0)
    skipped: int = Field(ge=0)
    errors: int = Field(ge=0)
    coverage_pct: float = Field(ge=0.0, le=100.0)
    counts_by_severity: dict[str, int] = Field(default_factory=dict)


class AuditDossier(BaseModel):
    """Complete, tamper-evident technical audit dossier ready for HTML, Markdown, JSON, or SARIF."""

    audit_id: str = Field(min_length=1)
    auditor_version: str = __version__
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    target_name: str
    target_url: str
    target_environment: EnvironmentKind
    safe_mode: bool = True
    language: ReportLanguage = "es"
    score: ScoreSummary
    compliance: ComplianceAssessment | None = None
    probe_results: list[ProbeResult] = Field(default_factory=list)
    findings: list[AuditFinding] = Field(default_factory=list)
    evidence_sha256: str = ""

    def compute_evidence_sha256(self) -> str:
        """Compute a canonical SHA-256 digest over dossier metadata, compliance, and findings."""
        canonical_payload = self.model_dump(mode="json", exclude={"evidence_sha256"})
        serialized = json.dumps(canonical_payload, sort_keys=True, ensure_ascii=False).encode(
            "utf-8"
        )
        return hashlib.sha256(serialized).hexdigest()

    def with_integrity_seal(self) -> "AuditDossier":
        """Return a copy stamped with its canonical SHA-256 evidence digest."""
        return self.model_copy(update={"evidence_sha256": self.compute_evidence_sha256()})

    def verify_integrity_seal(self) -> bool:
        """Verify that evidence_sha256 matches the canonical digest in constant time."""
        if not self.evidence_sha256:
            return False
        return hmac.compare_digest(self.evidence_sha256, self.compute_evidence_sha256())


def load_and_verify_dossier(path: str | Path) -> tuple[bool, AuditDossier, str]:
    """Load a sealed AuditDossier JSON file and verify its canonical SHA-256 seal."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Dossier file not found: '{file_path}'.")
    dossier = AuditDossier.model_validate_json(file_path.read_text(encoding="utf-8"))
    computed = dossier.compute_evidence_sha256()
    valid = bool(dossier.evidence_sha256) and hmac.compare_digest(dossier.evidence_sha256, computed)
    return valid, dossier, computed
