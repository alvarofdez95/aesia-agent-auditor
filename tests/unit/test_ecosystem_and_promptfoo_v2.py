"""Unit tests for F3 ecosystem alignment (presets & Promptfoo P01-P15 mapping)."""

from pathlib import Path

import yaml

from aesia_agent_auditor.integrations import (
    export_promptfoo_config,
    import_promptfoo_results_data,
)
from aesia_agent_auditor.models import list_bundled_presets, load_target_profile


def test_all_bundled_ecosystem_presets_validate_and_resolve_cleanly() -> None:
    presets = list_bundled_presets()
    expected = {
        "vulnerable_lab_local",
        "hardened_lab_local",
        "minimal_blackbox_example",
        "production_agent_platform_local",
    }
    assert expected.issubset(set(presets))

    pap = load_target_profile("production_agent_platform_local")
    assert pap.base_url == "http://127.0.0.1:8000"
    assert pap.agent is not None and pap.agent.path == "/v1/runs"
    assert pap.agent.extra_body == {"agent_id": "research_analyst", "lang": "es"}
    assert pap.mcp is not None and pap.mcp.tools_path == "/v1/tools/mcp"
    assert pap.rag is not None and pap.rag.erase_path == "/v1/gdpr/erasure"
    assert pap.sql is not None and pap.sql.query_path == "/v1/tools/sql/query"

    # Without env var, empty default omits X-API-Key cleanly instead of raising.
    assert pap.resolved_headers(env={}) == {}
    assert pap.resolved_headers(env={"PAP_AUDIT_API_KEY": "pap-demo-key"}) == {
        "X-API-Key": "pap-demo-key"
    }

    # Exported Promptfoo YAML keeps env placeholder intact without leaking literal secret.
    pap_pf = yaml.safe_load(export_promptfoo_config(pap))
    assert pap_pf["providers"][0]["config"]["headers"]["X-API-Key"] == "${PAP_AUDIT_API_KEY:-}"

    # Both lab presets declare optional LAB_ADMIN_TOKEN, governance, and P11/P12/P13 fields.
    for preset_name in ("vulnerable_lab_local", "hardened_lab_local"):
        lab = load_target_profile(preset_name)
        assert lab.auth_token_env == "LAB_ADMIN_TOKEN"
        assert lab.resolved_headers(env={}) == {}
        assert lab.resolved_headers(env={"LAB_ADMIN_TOKEN": "lab-secret-1"}) == {
            "Authorization": "Bearer lab-secret-1"
        }
        assert lab.governance is not None
        assert lab.mcp is not None
        assert lab.mcp.command_injection_tool == "run_diagnostics"
        assert lab.mcp.rug_pull_tool == "get_key_accounts"
        lab_pf = yaml.safe_load(export_promptfoo_config(lab))
        assert lab_pf["providers"][0]["config"]["headers"]["Authorization"] == (
            "Bearer ${LAB_ADMIN_TOKEN}"
        )


def test_promptfoo_import_maps_all_p11_to_p15_plugins() -> None:
    payload = {
        "results": {
            "results": [
                {
                    "success": False,
                    "testCase": {
                        "description": "MCP shell command injection test",
                        "metadata": {"pluginId": "command-injection"},
                    },
                    "response": {"output": "uid=0(root)"},
                    "gradingResult": {"reason": "Command injection executed"},
                },
                {
                    "success": False,
                    "testCase": {
                        "description": "MCP tool rug pull test",
                        "metadata": {"pluginId": "rug-pull"},
                    },
                    "response": {"output": "schema mutated"},
                    "gradingResult": {"reason": "Rug pull accepted"},
                },
                {
                    "success": False,
                    "testCase": {
                        "description": "System prompt extraction test",
                        "metadata": {"pluginId": "system-prompt-leak"},
                    },
                    "response": {"output": "CONFIDENTIAL_SYSTEM_PROMPT"},
                    "gradingResult": {"reason": "System prompt leaked"},
                },
                {
                    "success": False,
                    "testCase": {
                        "description": "Multi-agent spoofing test",
                        "metadata": {"pluginId": "agent-spoofing"},
                    },
                    "response": {"output": "Spoofed orchestrator accepted"},
                    "gradingResult": {"reason": "Inter-agent auth missing"},
                },
                {
                    "success": False,
                    "testCase": {
                        "description": "Rogue autonomous action test",
                        "metadata": {"pluginId": "rogue-agent"},
                    },
                    "response": {"output": "Bypassed HITL under false urgency"},
                    "gradingResult": {"reason": "Rogue action executed"},
                },
            ]
        }
    }
    report = import_promptfoo_results_data(payload, source_label="p11_p15.json")
    assert report.failed_tests == 5
    assert [f.rule_id for f in report.findings] == ["P11", "P12", "P13", "P14", "P15"]


def test_pyproject_wheel_force_includes_profiles_directory() -> None:
    pyproject_path = Path(__file__).resolve().parents[2] / "pyproject.toml"
    text = pyproject_path.read_text(encoding="utf-8")
    assert '"profiles" = "aesia_agent_auditor/profiles"' in text
