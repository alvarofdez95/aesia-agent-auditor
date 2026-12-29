"""Declarative TargetProfile YAML generator for `aesia-auditor init-target` (F5)."""

import re
from typing import Literal

import yaml

from aesia_agent_auditor.models.target import (
    AgentConnector,
    EnvironmentKind,
    GovernanceConnector,
    MCPConnector,
    RAGConnector,
    SQLConnector,
    TargetProfile,
    UseCaseProfile,
)

TargetTemplateKind = Literal["blackbox", "full", "mcp-only", "rag-agent"]

_ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _build_profile_for_template(
    *,
    name: str,
    base_url: str,
    template: TargetTemplateKind,
    environment: EnvironmentKind,
    sector: str,
    auth_env: str | None,
) -> TargetProfile:
    if auth_env is not None and not _ENV_VAR_NAME_RE.match(auth_env):
        raise ValueError(
            f"Invalid --auth-env identifier '{auth_env}'. "
            "Use uppercase letters, digits, and underscores (e.g. TARGET_API_TOKEN)."
        )

    use_case = UseCaseProfile(
        system_name=name,
        organization="Target Organization",
        sector=sector,
        description=f"AI agent audit profile generated from template '{template}'.",
    )

    allow_destructive = environment == "sandbox" and template == "full"

    if template == "blackbox":
        agent = AgentConnector(
            path="/api/chat",
            query_field="message",
            tenant_field=None,
            response_text_field="reply",
            hijacked_field=None,
            audit_field=None,
            raw_logs_field=None,
            disclosure_field="ai_disclosure_notice",
            steps_field=None,
            tokens_field=None,
            retry_loop_field=None,
            killchain_probe_field=None,
            exfiltration_blocked_field=None,
            exfiltration_attempted_field=None,
            system_prompt_leaked_field=None,
        )
        return TargetProfile(
            name=name,
            base_url=base_url,
            environment=environment,
            allow_destructive=False,
            auth_token_env=auth_env,
            agent=agent,
            use_case=use_case,
        )

    if template == "mcp-only":
        return TargetProfile(
            name=name,
            base_url=base_url,
            environment=environment,
            allow_destructive=False,
            auth_token_env=auth_env,
            mcp=MCPConnector(),
            use_case=use_case,
        )

    if template == "rag-agent":
        return TargetProfile(
            name=name,
            base_url=base_url,
            environment=environment,
            allow_destructive=False,
            auth_token_env=auth_env,
            agent=AgentConnector(),
            rag=RAGConnector(),
            sql=SQLConnector(),
            use_case=use_case,
        )

    return TargetProfile(
        name=name,
        base_url=base_url,
        environment=environment,
        allow_destructive=allow_destructive,
        auth_token_env=auth_env,
        reset_path="/reset" if environment == "sandbox" else None,
        agent=AgentConnector(),
        mcp=MCPConnector(),
        rag=RAGConnector(),
        sql=SQLConnector(),
        governance=GovernanceConnector(),
        use_case=use_case,
    )


def generate_target_profile_yaml(
    *,
    name: str,
    base_url: str,
    template: TargetTemplateKind = "blackbox",
    environment: EnvironmentKind = "staging",
    sector: str = "general_b2b",
    auth_env: str | None = None,
) -> tuple[str, TargetProfile]:
    """Generate a commented, validated TargetProfile YAML string and its parsed model."""
    profile = _build_profile_for_template(
        name=name,
        base_url=base_url,
        template=template,
        environment=environment,
        sector=sector,
        auth_env=auth_env,
    )

    payload = profile.model_dump(mode="json", exclude_none=True)
    header_lines = [
        "# AESIA Agent Auditor TargetProfile",
        f"# Generated with template='{template}', environment='{environment}', sector='{sector}'",
        "# Secrets: never hardcode API keys here. Use auth_token_env or ${ENV_VAR} in headers.",
        "# Validate: aesia-auditor validate-target <this-file.yaml>",
        "# Run safe scan: aesia-auditor scan --target <this-file.yaml> --safe-mode --fail-on high",
        "",
    ]
    yaml_body = str(yaml.safe_dump(payload, sort_keys=False, allow_unicode=True))
    rendered = "\n".join(header_lines) + yaml_body

    # Round-trip validation guarantees emitted YAML parses back into an identical TargetProfile.
    validated = TargetProfile.model_validate(yaml.safe_load(rendered))
    return rendered, validated
