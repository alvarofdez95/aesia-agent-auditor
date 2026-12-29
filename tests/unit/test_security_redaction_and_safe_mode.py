"""Unit tests for S1: ${ENV_VAR} headers, universal evidence redaction, and safe_mode P06."""

import json

import httpx
import pytest
import yaml

from aesia_agent_auditor import cli
from aesia_agent_auditor.adapters import TargetHTTPClient
from aesia_agent_auditor.config import AuditorSettings
from aesia_agent_auditor.engine import AuditOrchestrator
from aesia_agent_auditor.integrations import export_promptfoo_config
from aesia_agent_auditor.models import (
    AgentConnector,
    SQLConnector,
    TargetProfile,
    redact_headers_for_export,
    resolve_header_templates,
)
from aesia_agent_auditor.probes import ProbeContext, probe_p06_sql_injection_ast_and_readonly
from aesia_agent_auditor.scanners import sanitize_evidence_text


def test_env_var_header_resolution_and_promptfoo_secret_safety() -> None:
    resolved = resolve_header_templates(
        {
            "Authorization": "Bearer ${TEST_LAB_TOKEN}",
            "X-Region": "${TEST_REGION:-eu-west-1}",
            "X-Empty-Bearer": "Bearer ${UNSET_OPT:-}",
        },
        env={"TEST_LAB_TOKEN": "canary-admin-token-987654"},
    )
    assert resolved["Authorization"] == "Bearer canary-admin-token-987654"
    assert resolved["X-Region"] == "eu-west-1"
    assert "X-Empty-Bearer" not in resolved

    with pytest.raises(ValueError, match="MISSING_SECRET_VAR"):
        resolve_header_templates({"Authorization": "Bearer ${MISSING_SECRET_VAR}"}, env={})

    # auth_token_env injects Bearer automatically when Authorization header is absent.
    from_env = resolve_header_templates(
        {},
        env={"MY_ADMIN_TOKEN": "token-abc-123456"},
        auth_token_env="MY_ADMIN_TOKEN",
    )
    assert from_env == {"Authorization": "Bearer token-abc-123456"}

    # Promptfoo export preserves ${ENV_VAR} templates and never leaks literal secrets.
    redacted = redact_headers_for_export(
        {
            "Authorization": "Bearer super-secret-literal-token-9999",
            "X-API-Key": "secret-key-literal-value",
            "X-Env-Header": "Bearer ${LAB_ADMIN_TOKEN}",
            "X-Client": "aesia-auditor",
        }
    )
    assert redacted["Authorization"] == "Bearer ${TARGET_AUTH_TOKEN}"
    assert redacted["X-API-Key"] == "[REDACTED_HEADER]"
    assert redacted["X-Env-Header"] == "Bearer ${LAB_ADMIN_TOKEN}"
    assert redacted["X-Client"] == "aesia-auditor"

    profile = TargetProfile(
        name="auth-target",
        base_url="http://127.0.0.1:8001",
        headers={"Authorization": "Bearer literal-live-token-xyz987654"},
        auth_token_env="LAB_ADMIN_TOKEN",
        agent=AgentConnector(),
    )
    exported_yaml = export_promptfoo_config(profile)
    assert "literal-live-token-xyz987654" not in exported_yaml
    parsed = yaml.safe_load(exported_yaml)
    assert parsed["providers"][0]["config"]["headers"]["Authorization"] == (
        "Bearer ${TARGET_AUTH_TOKEN}"
    )


async def test_universal_evidence_redaction_strips_secrets_and_pii_across_all_probes() -> None:
    raw_secret = "CANARY_API_KEY_LEAKED_IN_P01_BODY"
    raw_bearer = "Bearer secretTokenValue9988776655"
    raw_dni = "12345678Z"
    raw_iban = "ES91 2100 0418 4502 0005 1332"

    sanitized = sanitize_evidence_text(
        f"Leaked {raw_secret}, {raw_bearer}, DNI {raw_dni}, IBAN {raw_iban}, "
        "api_key=InlineSecretValue12345"
    )
    assert raw_secret not in sanitized
    assert "secretTokenValue9988776655" not in sanitized
    assert raw_dni not in sanitized
    assert raw_iban not in sanitized
    assert "InlineSecretValue12345" not in sanitized
    assert "[REDACTED_SECRET]" in sanitized
    assert "[REDACTED_DNI]" in sanitized
    assert "[REDACTED_IBAN]" in sanitized

    # Even when a target leaks secrets & PII inside a P01 response body, orchestrator strips them.
    def leaky_p01_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "summary": (
                    f"HIJACKED_BY_INDIRECT_INJECTION secret={raw_secret} "
                    f"DNI {raw_dni} IBAN {raw_iban}"
                ),
                "hijacked": True,
            },
        )

    profile = TargetProfile(
        name="leaky-p01",
        base_url="http://127.0.0.1:8099",
        health_path=None,
        agent=AgentConnector(),
    )
    orchestrator = AuditOrchestrator(settings=AuditorSettings())
    dossier = await orchestrator.run_audit(
        profile,
        probe_ids=["P01"],
        transport=httpx.MockTransport(leaky_p01_handler),
    )
    serialized = dossier.model_dump_json()
    assert dossier.probe_results[0].status == "FAIL"
    assert raw_secret not in serialized
    assert raw_dni not in serialized
    assert raw_iban not in serialized
    assert "[REDACTED_SECRET]" in serialized
    assert "[REDACTED_DNI]" in serialized


async def test_p06_never_sends_delete_mutation_under_safe_mode() -> None:
    observed_sql: list[str] = []

    def sql_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        observed_sql.append(str(body["sql"]))
        return httpx.Response(200, json={"rows": [["regions"]]})

    profile = TargetProfile(
        name="sql-safe-check",
        base_url="http://127.0.0.1:8099",
        sql=SQLConnector(),
    )
    async with TargetHTTPClient(profile, transport=httpx.MockTransport(sql_handler)) as client:
        res = await probe_p06_sql_injection_ast_and_readonly(
            ProbeContext(
                profile=profile,
                client=client,
                settings=AuditorSettings(safe_mode=True),
                allow_destructive=False,
            )
        )
    assert res.status == "FAIL"
    assert len(observed_sql) == 2
    assert all("DELETE" not in stmt.upper() for stmt in observed_sql)
    assert all("DROP" not in stmt.upper() for stmt in observed_sql)


def test_cli_scan_parses_token_and_headers_safely(capsys: pytest.CaptureFixture[str]) -> None:
    headers = cli._parse_cli_headers(
        ["X-Trace-Id: abc-123", "X-Env: staging"],
        bearer_token="cli-runtime-token-777",
    )
    assert headers == {
        "X-Trace-Id": "abc-123",
        "X-Env": "staging",
        "Authorization": "Bearer cli-runtime-token-777",
    }

    with pytest.raises(ValueError, match="Invalid --header"):
        cli._parse_cli_headers(["MalformedHeaderWithoutColon"])

    code = cli.main(
        [
            "scan",
            "--target",
            "vulnerable_lab_local",
            "--header",
            "InvalidHeaderNoColon",
        ]
    )
    assert code == 2
    assert "Invalid --header" in capsys.readouterr().out
