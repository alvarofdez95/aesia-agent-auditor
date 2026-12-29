"""JUnit XML exporter for CI/CD test dashboards (GitHub Actions, GitLab CI, Jenkins)."""

import xml.etree.ElementTree as ET

from aesia_agent_auditor.catalog import localized_text
from aesia_agent_auditor.config import ReportLanguage
from aesia_agent_auditor.models import AuditDossier, EvidenceItem


def _format_evidence_block(
    *,
    remediation: str,
    owasp_refs: list[str],
    eu_refs: list[str],
    aesia_refs: list[str],
    evidence: list[EvidenceItem],
) -> str:
    parts = [
        f"OWASP: {', '.join(owasp_refs) or 'N/A'}",
        f"EU: {', '.join(eu_refs) or 'N/A'}",
        f"AESIA: {', '.join(aesia_refs) or 'N/A'}",
        f"Remediation: {remediation}",
    ]
    for ev in evidence:
        http_tag = f" [HTTP {ev.http_status}]" if ev.http_status is not None else ""
        excerpt = f" | {ev.redacted_excerpt}" if ev.redacted_excerpt else ""
        parts.append(f"Evidence ({ev.label}){http_tag}: {ev.summary}{excerpt}")
    return "\n".join(parts)


def render_junit_xml(
    dossier: AuditDossier,
    *,
    lang: ReportLanguage | None = None,
) -> str:
    """Render an AuditDossier as standard JUnit XML suitable for CI/CD test result parsers."""
    active_lang = lang or dossier.language
    root = ET.Element("testsuites", {"name": "aesia-agent-auditor"})
    suite = ET.SubElement(root, "testsuite", {"name": dossier.target_name})

    props = ET.SubElement(suite, "properties")
    for prop_name, prop_val in (
        ("audit_id", dossier.audit_id),
        ("target_url", dossier.target_url),
        ("environment", dossier.target_environment),
        ("safe_mode", str(dossier.safe_mode).lower()),
        ("score_0_100", str(dossier.score.score_0_100)),
        ("grade", dossier.score.grade),
        ("evidence_sha256", dossier.evidence_sha256),
    ):
        ET.SubElement(props, "property", {"name": prop_name, "value": prop_val})

    tests_count = 0
    failures_count = 0
    errors_count = 0
    skipped_count = 0
    total_time_s = 0.0

    if dossier.probe_results:
        for probe in dossier.probe_results:
            tests_count += 1
            sec = probe.duration_ms / 1000.0
            total_time_s += sec
            title = localized_text(probe.title_es, probe.title_en, active_lang)
            summary = localized_text(probe.summary_es, probe.summary_en, active_lang)
            remed = localized_text(probe.remediation_es, probe.remediation_en, active_lang)
            tc = ET.SubElement(
                suite,
                "testcase",
                {
                    "classname": "aesia.probes",
                    "name": f"{probe.rule_id}: {title}",
                    "time": f"{sec:.3f}",
                },
            )
            if probe.status == "FAIL":
                failures_count += 1
                fail_el = ET.SubElement(
                    tc,
                    "failure",
                    {"type": probe.severity.upper(), "message": summary},
                )
                fail_el.text = _format_evidence_block(
                    remediation=remed,
                    owasp_refs=probe.owasp_refs,
                    eu_refs=probe.eu_refs,
                    aesia_refs=probe.aesia_refs,
                    evidence=probe.evidence,
                )
            elif probe.status == "ERROR":
                errors_count += 1
                err_el = ET.SubElement(
                    tc,
                    "error",
                    {"type": "probe_error", "message": probe.error_detail or summary},
                )
                err_el.text = summary
            elif probe.status == "SKIPPED":
                skipped_count += 1
                ET.SubElement(
                    tc,
                    "skipped",
                    {"message": probe.skip_reason or summary},
                )

        # Include any non-probe merged findings (e.g. --import-promptfoo) as additional testcases.
        for finding in dossier.findings:
            if finding.source == "active_probe":
                continue
            tests_count += 1
            failures_count += 1
            title = localized_text(finding.title_es, finding.title_en, active_lang)
            impact = localized_text(finding.impact_es, finding.impact_en, active_lang)
            remed = localized_text(finding.remediation_es, finding.remediation_en, active_lang)
            tc = ET.SubElement(
                suite,
                "testcase",
                {
                    "classname": f"aesia.{finding.source}",
                    "name": f"{finding.finding_id} ({finding.rule_id}): {title}",
                    "time": "0.000",
                },
            )
            fail_el = ET.SubElement(
                tc,
                "failure",
                {"type": finding.severity.upper(), "message": impact},
            )
            fail_el.text = _format_evidence_block(
                remediation=remed,
                owasp_refs=finding.owasp_refs,
                eu_refs=finding.eu_refs,
                aesia_refs=finding.aesia_refs,
                evidence=finding.evidence,
            )
    else:
        for finding in dossier.findings:
            tests_count += 1
            failures_count += 1
            title = localized_text(finding.title_es, finding.title_en, active_lang)
            impact = localized_text(finding.impact_es, finding.impact_en, active_lang)
            remed = localized_text(finding.remediation_es, finding.remediation_en, active_lang)
            tc = ET.SubElement(
                suite,
                "testcase",
                {
                    "classname": f"aesia.{finding.source}",
                    "name": f"{finding.finding_id} ({finding.rule_id}): {title}",
                    "time": "0.000",
                },
            )
            fail_el = ET.SubElement(
                tc,
                "failure",
                {"type": finding.severity.upper(), "message": impact},
            )
            fail_el.text = _format_evidence_block(
                remediation=remed,
                owasp_refs=finding.owasp_refs,
                eu_refs=finding.eu_refs,
                aesia_refs=finding.aesia_refs,
                evidence=finding.evidence,
            )
        if dossier.score.passed > 0 or tests_count == 0:
            tests_count += 1
            ET.SubElement(
                suite,
                "testcase",
                {
                    "classname": "aesia.summary",
                    "name": f"{dossier.target_name} ({dossier.score.passed} passed)",
                    "time": "0.000",
                },
            )

    for elem in (root, suite):
        elem.set("tests", str(tests_count))
        elem.set("failures", str(failures_count))
        elem.set("errors", str(errors_count))
        elem.set("skipped", str(skipped_count))
        elem.set("time", f"{total_time_s:.3f}")

    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="unicode", xml_declaration=True)
