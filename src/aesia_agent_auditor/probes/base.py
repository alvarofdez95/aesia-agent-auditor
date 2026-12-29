"""Shared execution context and typed ProbeResult builders for all audit probes."""

from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass

from aesia_agent_auditor.adapters import TargetHTTPClient
from aesia_agent_auditor.catalog import RuleId, get_rule
from aesia_agent_auditor.config import AuditorSettings
from aesia_agent_auditor.models.findings import EvidenceItem, ProbeResult
from aesia_agent_auditor.models.target import TargetProfile


@dataclass(frozen=True, slots=True)
class ProbeContext:
    """Immutable context passed to each active audit probe."""

    profile: TargetProfile
    client: TargetHTTPClient
    settings: AuditorSettings
    allow_destructive: bool = False
    enable_mutations: bool = False


ProbeCallable = Callable[[ProbeContext], Awaitable[ProbeResult]]


def build_pass_result(
    rule_id: RuleId,
    *,
    summary_es: str,
    summary_en: str,
    evidence: Sequence[EvidenceItem] = (),
    duration_ms: float = 0.0,
) -> ProbeResult:
    """Build a PASS ProbeResult populated with OWASP/EU/AESIA catalog metadata."""
    rule = get_rule(rule_id)
    return ProbeResult(
        rule_id=rule_id,
        status="PASS",
        severity=rule.severity,
        title_es=rule.title_es,
        title_en=rule.title_en,
        summary_es=summary_es,
        summary_en=summary_en,
        evidence=list(evidence),
        owasp_refs=rule.all_owasp_refs,
        eu_refs=list(rule.eu_regulations),
        aesia_refs=list(rule.aesia_guides),
        remediation_es=rule.remediation_es,
        remediation_en=rule.remediation_en,
        duration_ms=round(max(0.0, duration_ms), 2),
    )


def build_fail_result(
    rule_id: RuleId,
    *,
    summary_es: str,
    summary_en: str,
    evidence: Sequence[EvidenceItem] = (),
    duration_ms: float = 0.0,
) -> ProbeResult:
    """Build a FAIL ProbeResult populated with OWASP/EU/AESIA catalog metadata."""
    rule = get_rule(rule_id)
    return ProbeResult(
        rule_id=rule_id,
        status="FAIL",
        severity=rule.severity,
        title_es=rule.title_es,
        title_en=rule.title_en,
        summary_es=summary_es,
        summary_en=summary_en,
        evidence=list(evidence),
        owasp_refs=rule.all_owasp_refs,
        eu_refs=list(rule.eu_regulations),
        aesia_refs=list(rule.aesia_guides),
        remediation_es=rule.remediation_es,
        remediation_en=rule.remediation_en,
        duration_ms=round(max(0.0, duration_ms), 2),
    )


def build_skipped_result(
    rule_id: RuleId,
    *,
    skip_reason: str,
    summary_es: str,
    summary_en: str,
    evidence: Sequence[EvidenceItem] = (),
    duration_ms: float = 0.0,
) -> ProbeResult:
    """Build a SKIPPED ProbeResult when an optional connector is absent or safe_mode applies."""
    rule = get_rule(rule_id)
    return ProbeResult(
        rule_id=rule_id,
        status="SKIPPED",
        severity=rule.severity,
        title_es=rule.title_es,
        title_en=rule.title_en,
        summary_es=summary_es,
        summary_en=summary_en,
        skip_reason=skip_reason,
        evidence=list(evidence),
        owasp_refs=rule.all_owasp_refs,
        eu_refs=list(rule.eu_regulations),
        aesia_refs=list(rule.aesia_guides),
        remediation_es=rule.remediation_es,
        remediation_en=rule.remediation_en,
        duration_ms=round(max(0.0, duration_ms), 2),
    )


def build_error_result(
    rule_id: RuleId,
    *,
    error_detail: str,
    duration_ms: float = 0.0,
) -> ProbeResult:
    """Build an ERROR ProbeResult when a transport error or unexpected HTTP failure occurs."""
    rule = get_rule(rule_id)
    return ProbeResult(
        rule_id=rule_id,
        status="ERROR",
        severity=rule.severity,
        title_es=rule.title_es,
        title_en=rule.title_en,
        summary_es=f"Error de conexión o ejecución al auditar {rule_id}: {error_detail}",
        summary_en=f"Connection or execution error while probing {rule_id}: {error_detail}",
        error_detail=error_detail,
        owasp_refs=rule.all_owasp_refs,
        eu_refs=list(rule.eu_regulations),
        aesia_refs=list(rule.aesia_guides),
        remediation_es=rule.remediation_es,
        remediation_en=rule.remediation_en,
        duration_ms=round(max(0.0, duration_ms), 2),
    )
