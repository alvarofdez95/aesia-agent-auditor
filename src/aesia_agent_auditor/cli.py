"""Command-line interface for AESIA Agent Auditor."""

import argparse
import json
from collections.abc import Sequence
from typing import cast

import yaml
from pydantic import ValidationError

from aesia_agent_auditor import __version__
from aesia_agent_auditor.catalog import (
    AUDIT_RULE_CATALOG,
    AuditRuleSpec,
    RuleId,
    Severity,
    get_rule,
    list_rules,
)
from aesia_agent_auditor.config import AuditorSettings, ReportLanguage, get_settings
from aesia_agent_auditor.models import list_bundled_presets, load_target_profile

_VALID_RULE_IDS: tuple[str, ...] = tuple(rule.rule_id for rule in AUDIT_RULE_CATALOG)


def build_parser() -> argparse.ArgumentParser:
    """Create the top-level CLI parser for aesia-auditor."""
    parser = argparse.ArgumentParser(
        prog="aesia-auditor",
        description=(
            "Automated security and European compliance auditor for enterprise AI agents "
            "(OWASP Agentic/MCP Top 10, EU AI Act, GDPR, AESIA Guides)."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="Validate active auditor settings and print a diagnostic JSON summary.",
    )

    subparsers = parser.add_subparsers(dest="command")

    rules_parser = subparsers.add_parser(
        "rules",
        help="List all audit rules (P01-P10) with OWASP, EU AI Act, GDPR, and AESIA mappings.",
    )
    rules_parser.add_argument(
        "--lang",
        choices=("es", "en", "bilingual"),
        default=None,
        help="Display language (defaults to AuditorSettings.default_lang).",
    )
    rules_parser.add_argument(
        "--severity",
        choices=("critical", "high", "medium", "low"),
        default=None,
        help="Filter rules by severity.",
    )
    rules_parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit audit rules catalog as JSON.",
    )

    show_parser = subparsers.add_parser(
        "show",
        help="Inspect full bilingual details and compliance mappings for one rule (P01-P10).",
    )
    show_parser.add_argument(
        "rule_id",
        type=str.upper,
        choices=_VALID_RULE_IDS,
        help="Rule identifier (P01 through P10, case-insensitive).",
    )
    show_parser.add_argument(
        "--lang",
        choices=("es", "en", "bilingual"),
        default=None,
        help="Display language (defaults to AuditorSettings.default_lang).",
    )
    show_parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit rule specification as JSON.",
    )

    validate_parser = subparsers.add_parser(
        "validate-target",
        help="Validate a YAML TargetProfile file or bundled preset name.",
    )
    validate_parser.add_argument(
        "target",
        help=(
            "Path to a YAML target profile or bundled preset name "
            "(e.g. vulnerable_lab_local, hardened_lab_local, minimal_blackbox_example)."
        ),
    )
    validate_parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit validated TargetProfile summary as JSON.",
    )

    return parser


def _format_rules_table(rules: Sequence[AuditRuleSpec], *, lang: ReportLanguage) -> str:
    lines = [
        f"AESIA Agent Auditor Rules ({len(rules)} rules, lang={lang})",
        "",
        "| ID | Severity | Weight | Destructive | Title | OWASP | AESIA |",
        "| :--- | :--- | :---: | :---: | :--- | :--- | :--- |",
    ]
    for rule in rules:
        owasp = ", ".join(rule.owasp_codes)
        aesia = ", ".join(guide.split(":")[0] for guide in rule.aesia_guides)
        dest = "YES" if rule.destructive_probe else "NO"
        lines.append(
            f"| {rule.rule_id} | {rule.severity.upper()} | {rule.weight} | {dest} | "
            f"{rule.title(lang)} | {owasp} | {aesia} |"
        )
    return "\n".join(lines)


def _format_rule_detail(rule: AuditRuleSpec, *, lang: ReportLanguage) -> str:
    destructive_label = "yes (requires --allow-destructive)" if rule.destructive_probe else "no"
    lines = [
        f"# {rule.rule_id}: {rule.title(lang)} [{rule.severity.upper()}]",
        "",
        f"Weight:          {rule.weight}",
        f"Destructive:     {destructive_label}",
        f"Connectors:      {', '.join(rule.required_connectors)}",
        f"OWASP mappings:  {'; '.join(rule.all_owasp_refs)}",
        f"EU regulations:  {'; '.join(rule.eu_regulations)}",
        f"AESIA guides:    {'; '.join(rule.aesia_guides)}",
        "",
        f"Risk summary:    {rule.risk_summary(lang)}",
        f"Remediation:     {rule.remediation(lang)}",
    ]
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """Execute CLI command and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.check_config:
        try:
            settings: AuditorSettings = get_settings()
        except ValidationError as exc:
            print(f"Configuration error:\n{exc}")
            return 1
        summary = settings.public_summary()
        summary["bundled_presets"] = list_bundled_presets()
        print(json.dumps(summary, indent=2))
        return 0

    if args.command == "rules":
        settings = get_settings()
        lang = cast(ReportLanguage, args.lang or settings.default_lang)
        severity = cast(Severity | None, args.severity)
        rules = list_rules(severity=severity)
        if args.output_json:
            payload = [rule.model_dump() for rule in rules]
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print(_format_rules_table(rules, lang=lang))
        return 0

    if args.command == "show":
        settings = get_settings()
        lang = cast(ReportLanguage, args.lang or settings.default_lang)
        rule = get_rule(cast(RuleId, args.rule_id))
        if args.output_json:
            print(rule.model_dump_json(indent=2))
        else:
            print(_format_rule_detail(rule, lang=lang))
        return 0

    if args.command == "validate-target":
        try:
            profile = load_target_profile(args.target)
        except (FileNotFoundError, ValueError, ValidationError, yaml.YAMLError) as exc:
            print(f"Target validation error:\n{exc}")
            return 1

        summary_payload = {
            "valid": True,
            "name": profile.name,
            "base_url": profile.base_url,
            "environment": profile.environment,
            "allow_destructive": profile.allow_destructive,
            "available_connectors": profile.available_connectors(),
            "use_case_system": profile.use_case.system_name,
            "use_case_sector": profile.use_case.sector,
        }
        if args.output_json:
            print(json.dumps(summary_payload, indent=2, ensure_ascii=False))
        else:
            connectors = ", ".join(profile.available_connectors()) or "none"
            print(
                "\n".join(
                    [
                        f"Valid TargetProfile: {profile.name}",
                        f"- Base URL:          {profile.base_url}",
                        f"- Environment:       {profile.environment}",
                        f"- Allow destructive: {profile.allow_destructive}",
                        f"- Connectors:        {connectors}",
                        f"- Use case:          {profile.use_case.system_name} "
                        f"({profile.use_case.sector})",
                    ]
                )
            )
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
