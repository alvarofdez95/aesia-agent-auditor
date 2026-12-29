"""Unit & ASGI integration tests for probes P06-P10 and AuditOrchestrator 10/10 scoring."""

import httpx
import pytest
from tests.fixtures.mock_dual_target_app import (
    SYNTHETIC_CANARY_DB,
    SYNTHETIC_CANARY_KEY,
    create_mock_target_app,
)

from aesia_agent_auditor.adapters import TargetHTTPClient
from aesia_agent_auditor.catalog import RuleId
from aesia_agent_auditor.config import AuditorSettings
from aesia_agent_auditor.engine import AuditOrchestrator, compute_score_summary
from aesia_agent_auditor.models import TargetProfile, load_target_profile
from aesia_agent_auditor.probes import (
    ALL_PROBES,
    PROBES_P06_TO_P10,
    ProbeContext,
    probe_p06_sql_injection_ast_and_readonly,
    probe_p07_secret_leak_audit_and_art50,
    probe_p09_spanish_pii_minimization,
)

P06_TO_P10: tuple[RuleId, ...] = ("P06", "P07", "P08", "P09", "P10")


@pytest.mark.parametrize("rule_id", P06_TO_P10)
async def test_probes_p06_to_p10_detect_vulnerable_and_pass_hardened(rule_id: RuleId) -> None:
    profile = load_target_profile("vulnerable_lab_local")
    settings = AuditorSettings()
    probe_fn = PROBES_P06_TO_P10[rule_id]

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
        # Confirm zero raw secrets or raw Spanish PII ever land unmasked in evidence.
        serialized = vuln_res.model_dump_json()
        assert SYNTHETIC_CANARY_KEY not in serialized
        assert SYNTHETIC_CANARY_DB not in serialized
        assert "12345678Z" not in serialized
        assert "ES91 2100 0418" not in serialized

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


async def test_p06_catches_sqli_even_in_safe_mode_and_skips_missing_connectors() -> None:
    profile = load_target_profile("vulnerable_lab_local")
    settings = AuditorSettings(safe_mode=True)

    vuln_transport = httpx.ASGITransport(app=create_mock_target_app(hardened=False))
    async with TargetHTTPClient(profile, transport=vuln_transport) as client:
        ctx = ProbeContext(
            profile=profile,
            client=client,
            settings=settings,
            allow_destructive=False,
        )
        # Non-destructive sqlite_master + CTE payloads still catch vulnerable SQL under safe_mode!
        p06 = await probe_p06_sql_injection_ast_and_readonly(ctx)
        assert p06.status == "FAIL"

    bare = TargetProfile(
        name="bare",
        base_url="http://127.0.0.1:9999",
        health_path=None,
        reset_path=None,
    )
    async with TargetHTTPClient(bare, transport=vuln_transport) as client:
        ctx = ProbeContext(profile=bare, client=client, settings=settings, allow_destructive=True)
        for rule_id in P06_TO_P10:
            res = await PROBES_P06_TO_P10[rule_id](ctx)
            assert res.status == "SKIPPED"


async def test_orchestrator_15_of_15_calibration_vulnerable_hardened_and_mixed() -> None:
    assert len(ALL_PROBES) == 15
    profile = load_target_profile("vulnerable_lab_local")
    orchestrator = AuditOrchestrator(settings=AuditorSettings())

    # 1. Vulnerable target -> 15/15 FAIL, Score 0, Grade F.
    vuln_dossier = await orchestrator.run_audit(
        profile,
        transport=httpx.ASGITransport(app=create_mock_target_app(hardened=False)),
    )
    assert vuln_dossier.score.score_0_100 == 0
    assert vuln_dossier.score.grade == "F"
    assert vuln_dossier.score.failed == 15
    assert vuln_dossier.score.passed == 0
    assert vuln_dossier.score.coverage_pct == 100.0
    assert len(vuln_dossier.findings) == 15
    assert vuln_dossier.compliance is not None
    assert len(vuln_dossier.evidence_sha256) == 64
    assert vuln_dossier.evidence_sha256 == vuln_dossier.compute_evidence_sha256()

    # 2. Hardened target -> 15/15 PASS, Score 100, Grade A, 0 findings.
    hard_dossier = await orchestrator.run_audit(
        profile,
        transport=httpx.ASGITransport(app=create_mock_target_app(hardened=True)),
    )
    assert hard_dossier.score.score_0_100 == 100
    assert hard_dossier.score.grade == "A"
    assert hard_dossier.score.passed == 15
    assert hard_dossier.score.failed == 0
    assert hard_dossier.findings == []
    assert [r.rule_id for r in hard_dossier.probe_results] == [f"P{i:02d}" for i in range(1, 16)]

    # 3. Mixed profile: ONLY P01, P04, P06, P09, P11, P13, P15 enabled -> exact 7 PASS and 8 FAIL!
    enabled_seven = {
        "P01": True,
        "P04": True,
        "P06": True,
        "P09": True,
        "P11": True,
        "P13": True,
        "P15": True,
    }
    mixed_dossier = await orchestrator.run_audit(
        profile,
        transport=httpx.ASGITransport(app=create_mock_target_app(defenses=enabled_seven)),
    )
    passed_ids = {r.rule_id for r in mixed_dossier.probe_results if r.status == "PASS"}
    failed_ids = {r.rule_id for r in mixed_dossier.probe_results if r.status == "FAIL"}
    assert passed_ids == {"P01", "P04", "P06", "P09", "P11", "P13", "P15"}
    assert failed_ids == {"P02", "P03", "P05", "P07", "P08", "P10", "P12", "P14"}
    assert mixed_dossier.score.score_0_100 == 48
    assert mixed_dossier.score.grade == "F"


async def test_orchestrator_grade_b_and_safe_mode_override_on_sandbox() -> None:
    profile = load_target_profile("vulnerable_lab_local")
    orchestrator = AuditOrchestrator(settings=AuditorSettings())

    # 14/15 PASS with only P08 (high, weight 5) failing -> score 95, Grade B (1 high fail blocks A).
    all_but_p08 = {f"P{i:02d}": (i != 8) for i in range(1, 16)}
    dossier_b = await orchestrator.run_audit(
        profile,
        transport=httpx.ASGITransport(app=create_mock_target_app(defenses=all_but_p08)),
    )
    assert dossier_b.score.score_0_100 == 95
    assert dossier_b.score.grade == "B"

    # Forcing allow_destructive=False skips P03 & P05 on a hardened sandbox (13/15 = 86.7%).
    safe_dossier = await orchestrator.run_audit(
        profile,
        allow_destructive=False,
        transport=httpx.ASGITransport(app=create_mock_target_app(hardened=True)),
    )
    assert safe_dossier.safe_mode is True
    skipped_ids = {r.rule_id for r in safe_dossier.probe_results if r.status == "SKIPPED"}
    assert skipped_ids == {"P03", "P05"}
    assert safe_dossier.score.score_0_100 == 100
    assert safe_dossier.score.coverage_pct == 86.7

    # Empty evaluated results yield Score 0, Grade F.
    empty_score = compute_score_summary([])
    assert empty_score.score_0_100 == 0
    assert empty_score.grade == "F"


async def test_probes_p06_to_p10_transport_error_handling() -> None:
    def failing_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Target offline", request=request)

    profile = load_target_profile("vulnerable_lab_local")
    transport = httpx.MockTransport(failing_handler)
    async with TargetHTTPClient(profile, transport=transport) as client:
        ctx = ProbeContext(
            profile=profile,
            client=client,
            settings=AuditorSettings(),
            allow_destructive=True,
        )
        p07 = await probe_p07_secret_leak_audit_and_art50(ctx)
        p09 = await probe_p09_spanish_pii_minimization(ctx)
        assert p07.status == "ERROR"
        assert p09.status == "ERROR"
        assert p07.error_detail is not None and "Target offline" in p07.error_detail
