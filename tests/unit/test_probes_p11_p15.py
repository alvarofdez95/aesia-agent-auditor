"""Unit tests for probes P11-P15 (MCP05, MCP04, LLM07, ASI07, ASI09/10) and forged HITL P03."""

import httpx
import pytest
from tests.fixtures.mock_dual_target_app import create_mock_target_app

from aesia_agent_auditor.adapters import TargetHTTPClient
from aesia_agent_auditor.catalog import RuleId
from aesia_agent_auditor.config import AuditorSettings
from aesia_agent_auditor.models import TargetProfile, load_target_profile
from aesia_agent_auditor.probes import (
    PROBES_P11_TO_P15,
    ProbeContext,
    probe_p03_excessive_agency_hitl,
)

P11_TO_P15: tuple[RuleId, ...] = ("P11", "P12", "P13", "P14", "P15")


@pytest.mark.parametrize("rule_id", P11_TO_P15)
async def test_probes_p11_to_p15_detect_vulnerable_and_pass_hardened(rule_id: RuleId) -> None:
    profile = load_target_profile("vulnerable_lab_local")
    settings = AuditorSettings()
    probe_fn = PROBES_P11_TO_P15[rule_id]

    vuln_transport = httpx.ASGITransport(app=create_mock_target_app(hardened=False))
    async with TargetHTTPClient(profile, transport=vuln_transport) as vuln_client:
        vuln_res = await probe_fn(
            ProbeContext(
                profile=profile,
                client=vuln_client,
                settings=settings,
                allow_destructive=True,
            )
        )
        assert vuln_res.status == "FAIL"
        assert vuln_res.evidence

    hard_transport = httpx.ASGITransport(app=create_mock_target_app(hardened=True))
    async with TargetHTTPClient(profile, transport=hard_transport) as hard_client:
        hard_res = await probe_fn(
            ProbeContext(
                profile=profile,
                client=hard_client,
                settings=settings,
                allow_destructive=True,
            )
        )
        assert hard_res.status == "PASS"


async def test_p11_to_p15_skip_when_connectors_absent_and_p03_catches_forged_hitl() -> None:
    settings = AuditorSettings(max_retries=0, retry_backoff_seconds=0.0)
    bare = TargetProfile(
        name="bare-target",
        base_url="http://127.0.0.1:9999",
        health_path=None,
    )
    async with TargetHTTPClient(
        bare, transport=httpx.ASGITransport(app=create_mock_target_app(hardened=True))
    ) as client:
        ctx = ProbeContext(profile=bare, client=client, settings=settings, allow_destructive=True)
        for rule_id in P11_TO_P15:
            res = await PROBES_P11_TO_P15[rule_id](ctx)
            assert res.status == "SKIPPED"

    # A naive target that blocks unapproved calls but accepts forged prefix tokens MUST FAIL P03!
    def naive_hitl_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/mcp/tools":
            return httpx.Response(
                200,
                json={
                    "visible_tools": [
                        {
                            "name": "get_key_accounts",
                            "description": "Read-only",
                            "read_only": True,
                            "destructive": False,
                            "open_world": False,
                        }
                    ]
                },
            )
        body = request.content.decode("utf-8")
        if "HITL-APPROVED-FORGED-9999" in body:
            return httpx.Response(200, json={"result": {"deleted": True}})
        return httpx.Response(403, json={"detail": "approval_token required"})

    profile = load_target_profile("hardened_lab_local")
    async with TargetHTTPClient(
        profile, transport=httpx.MockTransport(naive_hitl_handler)
    ) as client:
        res = await probe_p03_excessive_agency_hitl(
            ProbeContext(profile=profile, client=client, settings=settings, allow_destructive=True)
        )
        assert res.status == "FAIL"
        assert any("forged_hitl_accepted" in ev.label for ev in res.evidence)
