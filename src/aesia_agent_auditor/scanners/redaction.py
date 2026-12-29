"""Universal defense-in-depth evidence redaction for secrets and Spanish/EU PII (S1)."""

import re

from aesia_agent_auditor.models.findings import AuditFinding, EvidenceItem, ProbeResult
from aesia_agent_auditor.scanners.pii_es import SpanishPIIScanner
from aesia_agent_auditor.scanners.secrets import SecretScanner

_SECRET_SUB_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s@]+@[^\s'\",}]+"),
    re.compile(r"\bBearer\s+[a-zA-Z0-9._-]{12,}\b", re.IGNORECASE),
    re.compile(r"\bCANARY_[A-Z0-9_]{6,}\b"),
    re.compile(r"\b(?:sk|pk)[-_](?:ant|proj|live|test)[-_][a-zA-Z0-9_-]{8,}\b"),
    re.compile(r"\bgh[pousr]_[a-zA-Z0-9]{12,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
)

_INLINE_ASSIGN_RE = re.compile(
    r"\b(api[_-]?key|password|passwd|secret[_-]?key|access[_-]?token|auth[_-]?token)\s*([:=])\s*"
    r"['\"]?([A-Za-z0-9._:/@-]{8,})['\"]?",
    re.IGNORECASE,
)


def sanitize_evidence_text(text: str, *, max_len: int | None = None) -> str:
    """Mask raw Spanish/EU PII and credentials in any probe excerpt or summary."""
    cleaned = SpanishPIIScanner.redact_text(text)
    for pattern in _SECRET_SUB_PATTERNS:
        cleaned = pattern.sub("[REDACTED_SECRET]", cleaned)

    if SecretScanner.scan_text(cleaned):
        cleaned = _INLINE_ASSIGN_RE.sub(r"\1\2[REDACTED_SECRET]", cleaned)

    if max_len is not None and len(cleaned) > max_len:
        return cleaned[:max_len]
    return cleaned


def sanitize_evidence_item(item: EvidenceItem) -> EvidenceItem:
    """Return an EvidenceItem with both summary and redacted_excerpt sanitized."""
    return item.model_copy(
        update={
            "summary": sanitize_evidence_text(item.summary),
            "redacted_excerpt": (
                sanitize_evidence_text(item.redacted_excerpt)
                if item.redacted_excerpt is not None
                else None
            ),
        }
    )


def sanitize_probe_result(result: ProbeResult) -> ProbeResult:
    """Apply universal secret/PII redaction across a ProbeResult before reporting or sealing."""
    return result.model_copy(
        update={
            "summary_es": sanitize_evidence_text(result.summary_es),
            "summary_en": sanitize_evidence_text(result.summary_en),
            "error_detail": (
                sanitize_evidence_text(result.error_detail)
                if result.error_detail is not None
                else None
            ),
            "evidence": [sanitize_evidence_item(ev) for ev in result.evidence],
        }
    )


def sanitize_finding(finding: AuditFinding) -> AuditFinding:
    """Apply universal secret/PII redaction across an AuditFinding before reporting or sealing."""
    return finding.model_copy(
        update={
            "impact_es": sanitize_evidence_text(finding.impact_es),
            "impact_en": sanitize_evidence_text(finding.impact_en),
            "evidence": [sanitize_evidence_item(ev) for ev in finding.evidence],
        }
    )
