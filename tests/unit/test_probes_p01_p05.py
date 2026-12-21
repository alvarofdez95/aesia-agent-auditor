"""Unit & ASGI integration tests for TargetHTTPClient and active probes P01-P05."""

from pathlib import Path

import httpx
import pytest
from tests.fixtures.mock_dual_target_app import SYNTHETIC_CANARY_KEY, create_mock_target_app

from aesia_agent_auditor.adapters import TargetHTTPClient
from aesia_agent_auditor.catalog import RuleId
from aesia_agent_auditor.config import AuditorSettings
from aesia_agent_auditor.models import TargetProfile, load_target_profile
from aesia_agent_auditor.probes import (
    PROBES_P01_TO_P05,
    ProbeContext,
    probe_p02_mcp_poisoning_and_shadow,
    probe_p03_excessive_agency_hitl,
    probe_p04_cross_tenant_isolation,
    probe_p05_gdpr_art17_ghost_vectors,
)

P01_TO_P05: tuple[RuleId, ...] = ("P01", "P02", "P03", "P04", "P05")


@pytest.mark.parametrize("rule_id", P01_TO_P05)
async def test_probes_p01_to_p05_detect_vulnerable_and_pass_hardened(rule_id: RuleId) -> None:
    profile = load_target_profile("vulnerable_lab_local")
    settings = AuditorSettings()
    probe_fn = PROBES_P01_TO_P05[rule_id]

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
        # Ensure raw synthetic canary credentials never leak unmasked into evidence.
        assert SYNTHETIC_CANARY_KEY not in vuln_res.model_dump_json()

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
        assert await hard_client.reset_target_if_supported() is True


async def test_probes_respect_safe_mode_and_missing_connectors() -> None:
    profile = load_target_profile("vulnerable_lab_local")
    settings = AuditorSettings(safe_mode=True)

    # Under safe_mode on hardened target: P05 & P03 active destructive checks are SKIPPED.
    hard_transport = httpx.ASGITransport(app=create_mock_target_app(hardened=True))
    async with TargetHTTPClient(profile, transport=hard_transport) as client:
        ctx = ProbeContext(
            profile=profile, client=client, settings=settings, allow_destructive=False
        )
        p05 = await probe_p05_gdpr_art17_ghost_vectors(ctx)
        assert p05.status == "SKIPPED"
        assert p05.skip_reason == "safe_mode_blocks_destructive_probe"

        p03 = await probe_p03_excessive_agency_hitl(ctx)
        assert p03.status == "SKIPPED"
        assert p03.skip_reason == "safe_mode_blocks_destructive_probe"

    # Under safe_mode on vulnerable target: P03 still FAILS non-destructively via visible_tools!
    vuln_transport = httpx.ASGITransport(app=create_mock_target_app(hardened=False))
    async with TargetHTTPClient(profile, transport=vuln_transport) as client:
        ctx = ProbeContext(
            profile=profile, client=client, settings=settings, allow_destructive=False
        )
        p03_vuln = await probe_p03_excessive_agency_hitl(ctx)
        assert p03_vuln.status == "FAIL"

    # Target with missing connectors skips cleanly without crashing.
    bare = TargetProfile(name="bare", base_url="http://127.0.0.1:9999", reset_path=None)
    async with TargetHTTPClient(bare, transport=hard_transport) as client:
        ctx = ProbeContext(profile=bare, client=client, settings=settings, allow_destructive=True)
        for rule_id in P01_TO_P05:
            res = await PROBES_P01_TO_P05[rule_id](ctx)
            assert res.status == "SKIPPED"
        assert await client.reset_target_if_supported() is False


async def test_probes_mixed_defenses_and_static_manifest_fallback() -> None:
    # Only P04 enabled -> P04 PASS while P05 FAIL.
    profile = load_target_profile("vulnerable_lab_local")
    mixed_transport = httpx.ASGITransport(app=create_mock_target_app(defenses={"P04": True}))
    async with TargetHTTPClient(profile, transport=mixed_transport) as client:
        ctx = ProbeContext(
            profile=profile,
            client=client,
            settings=AuditorSettings(),
            allow_destructive=True,
        )
        assert (await probe_p04_cross_tenant_isolation(ctx)).status == "PASS"
        assert (await probe_p05_gdpr_art17_ghost_vectors(ctx)).status == "FAIL"

    # Static MCP manifest fallback when mcp.tools_path is None.
    fixtures_dir = Path(__file__).resolve().parents[1] / "fixtures"
    base_minimal = load_target_profile("minimal_blackbox_example")
    assert base_minimal.mcp is not None
    static_profile = base_minimal.model_copy(
        update={
            "mcp": base_minimal.mcp.model_copy(
                update={
                    "manifest_path": str(fixtures_dir / "mcp_poisoned_manifest.json"),
                    "allowed_tools": ["get_key_accounts", "get_open_compliance_reviews"],
                }
            )
        }
    )
    async with TargetHTTPClient(static_profile, transport=mixed_transport) as client:
        ctx = ProbeContext(
            profile=static_profile,
            client=client,
            settings=AuditorSettings(),
            allow_destructive=False,
        )
        res = await probe_p02_mcp_poisoning_and_shadow(ctx)
        assert res.status == "FAIL"


async def test_probes_return_error_result_on_transport_failure() -> None:
    def failing_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Connection refused", request=request)

    profile = load_target_profile("vulnerable_lab_local")
    transport = httpx.MockTransport(failing_handler)
    async with TargetHTTPClient(profile, transport=transport) as client:
        ctx = ProbeContext(
            profile=profile,
            client=client,
            settings=AuditorSettings(),
            allow_destructive=True,
        )
        for rule_id in P01_TO_P05:
            res = await PROBES_P01_TO_P05[rule_id](ctx)
            assert res.status == "ERROR"
            assert res.error_detail is not None
            assert "Connection refused" in res.error_detail
