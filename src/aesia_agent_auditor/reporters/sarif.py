"""SARIF 2.1.0 exporter for native GitHub Code Scanning / Security tab integration."""

import hashlib
import json
from typing import Any

from aesia_agent_auditor import __version__
from aesia_agent_auditor.catalog import AUDIT_RULE_CATALOG, Severity, localized_text
from aesia_agent_auditor.config import ReportLanguage
from aesia_agent_auditor.models import AuditDossier, AuditFinding

SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_INFO_URI = "https://github.com/alvarofdez95/aesia-agent-auditor"

_SARIF_LEVEL: dict[Severity, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}
_SECURITY_SEVERITY_SCORE: dict[Severity, str] = {
    "critical": "9.5",
    "high": "7.5",
    "medium": "5.0",
    "low": "2.5",
}


def _fingerprint(dossier: AuditDossier, finding: AuditFinding) -> str:
    raw = f"{dossier.target_name}:{finding.rule_id}:{finding.finding_id}:{finding.source}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _artifact_uri(dossier: AuditDossier, finding: AuditFinding) -> str:
    if finding.source == "mcp_static" and not dossier.target_url.startswith(
        ("http://", "https://")
    ):
        return dossier.target_url
    return f"targets/{dossier.target_name}/{finding.rule_id.lower()}"


def render_sarif_dict(
    dossier: AuditDossier,
    *,
    lang: ReportLanguage | None = None,
) -> dict[str, Any]:
    """Build a valid SARIF 2.1.0 dictionary ready for GitHub upload-sarif."""
    active_lang = lang or dossier.language

    rules_list: list[dict[str, Any]] = []
    known_rule_ids: set[str] = set()
    for rule in AUDIT_RULE_CATALOG:
        known_rule_ids.add(rule.rule_id)
        tags = [
            "security",
            "ai-security",
            *rule.owasp_codes,
            *[g.split(":")[0] for g in rule.aesia_guides],
        ]
        rules_list.append(
            {
                "id": rule.rule_id,
                "name": f"AESIA_{rule.rule_id}",
                "shortDescription": {"text": rule.title(active_lang)},
                "fullDescription": {"text": rule.risk_summary(active_lang)},
                "help": {
                    "text": rule.remediation(active_lang),
                    "markdown": (
                        f"**Remediation:** {rule.remediation(active_lang)}\n\n"
                        f"- OWASP: {', '.join(rule.all_owasp_refs)}\n"
                        f"- EU: {', '.join(rule.eu_regulations)}\n"
                        f"- AESIA: {', '.join(rule.aesia_guides)}"
                    ),
                },
                "defaultConfiguration": {"level": _SARIF_LEVEL[rule.severity]},
                "properties": {
                    "tags": tags,
                    "precision": "high",
                    "security-severity": _SECURITY_SEVERITY_SCORE[rule.severity],
                },
            }
        )

    # Register any extra custom rule IDs (e.g., imported from Promptfoo).
    for finding in dossier.findings:
        if finding.rule_id not in known_rule_ids:
            known_rule_ids.add(finding.rule_id)
            title = localized_text(finding.title_es, finding.title_en, active_lang)
            remed = localized_text(finding.remediation_es, finding.remediation_en, active_lang)
            rules_list.append(
                {
                    "id": finding.rule_id,
                    "name": f"AESIA_{finding.rule_id}",
                    "shortDescription": {"text": title},
                    "help": {"text": remed},
                    "defaultConfiguration": {"level": _SARIF_LEVEL[finding.severity]},
                    "properties": {
                        "tags": ["security", "ai-security", finding.source],
                        "security-severity": _SECURITY_SEVERITY_SCORE[finding.severity],
                    },
                }
            )

    results_list: list[dict[str, Any]] = []
    for finding in dossier.findings:
        impact = localized_text(finding.impact_es, finding.impact_en, active_lang)
        remed = localized_text(finding.remediation_es, finding.remediation_en, active_lang)
        results_list.append(
            {
                "ruleId": finding.rule_id,
                "level": _SARIF_LEVEL[finding.severity],
                "message": {"text": f"{impact} | Remediation: {remed}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _artifact_uri(dossier, finding)},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": _fingerprint(dossier, finding),
                },
                "properties": {
                    "findingId": finding.finding_id,
                    "source": finding.source,
                    "severity": finding.severity,
                    "owasp": list(finding.owasp_refs),
                    "euRegulations": list(finding.eu_refs),
                    "aesiaGuides": list(finding.aesia_refs),
                    "evidenceCount": len(finding.evidence),
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AESIA Agent Auditor",
                        "version": __version__,
                        "informationUri": TOOL_INFO_URI,
                        "rules": rules_list,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "auditId": dossier.audit_id,
                            "targetName": dossier.target_name,
                            "targetUrl": dossier.target_url,
                            "score0To100": dossier.score.score_0_100,
                            "grade": dossier.score.grade,
                            "evidenceSha256": dossier.evidence_sha256,
                        },
                    }
                ],
                "results": results_list,
            }
        ],
    }


def render_sarif_json(
    dossier: AuditDossier,
    *,
    lang: ReportLanguage | None = None,
) -> str:
    """Serialize a SARIF 2.1.0 report as formatted UTF-8 JSON."""
    return json.dumps(render_sarif_dict(dossier, lang=lang), indent=2, ensure_ascii=False)
