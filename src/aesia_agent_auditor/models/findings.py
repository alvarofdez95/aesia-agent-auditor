"""Typed probe outcomes, redacted forensic evidence items, and normalized findings."""

from typing import Literal

from pydantic import BaseModel, Field

from aesia_agent_auditor.catalog.regulations import RuleId, Severity

ProbeStatus = Literal["PASS", "FAIL", "SKIPPED", "ERROR"]
FindingSource = Literal["active_probe", "mcp_static", "promptfoo_import"]


class EvidenceItem(BaseModel):
    """Single forensic proof item whose sensitive values must already be masked."""

    label: str = Field(min_length=1)
    summary: str = Field(min_length=1)
    redacted_excerpt: str | None = None
    http_status: int | None = Field(default=None, ge=100, le=599)


class ProbeResult(BaseModel):
    """Execution outcome for one probe (P01-P10) against a target profile."""

    rule_id: RuleId
    status: ProbeStatus
    severity: Severity
    title_es: str
    title_en: str
    summary_es: str
    summary_en: str
    skip_reason: str | None = None
    error_detail: str | None = None
    evidence: list[EvidenceItem] = Field(default_factory=list)
    owasp_refs: list[str] = Field(default_factory=list)
    eu_refs: list[str] = Field(default_factory=list)
    aesia_refs: list[str] = Field(default_factory=list)
    remediation_es: str
    remediation_en: str
    duration_ms: float = Field(default=0.0, ge=0.0)


class AuditFinding(BaseModel):
    """Normalized vulnerability finding emitted by active probes, static scanners, or Promptfoo."""

    finding_id: str = Field(min_length=1)
    rule_id: str = Field(min_length=1)
    source: FindingSource
    severity: Severity
    title_es: str
    title_en: str
    impact_es: str
    impact_en: str
    remediation_es: str
    remediation_en: str
    owasp_refs: list[str] = Field(default_factory=list)
    eu_refs: list[str] = Field(default_factory=list)
    aesia_refs: list[str] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)
