"""Unit tests for R1: HTTP retries/backoff, semaphore concurrency, and SHA-256 verify CLI."""

import asyncio
import json
from pathlib import Path

import httpx
import pytest
from tests.fixtures.mock_dual_target_app import create_mock_target_app

from aesia_agent_auditor import cli
from aesia_agent_auditor.adapters import TargetConnectionError, TargetHTTPClient
from aesia_agent_auditor.config import AuditorSettings
from aesia_agent_auditor.engine import AuditOrchestrator
from aesia_agent_auditor.models import (
    AgentConnector,
    TargetProfile,
    load_and_verify_dossier,
    load_target_profile,
)


async def test_http_client_retries_transient_503_and_connect_errors() -> None:
    calls = {"count": 0}

    def flaky_handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        if calls["count"] == 1:
            raise httpx.ConnectError("transient network drop", request=request)
        if calls["count"] == 2:
            return httpx.Response(503, json={"detail": "temporarily unavailable"})
        return httpx.Response(200, json={"status": "ok"})

    profile = TargetProfile(
        name="flaky-target",
        base_url="http://127.0.0.1:8099",
        verify_tls=False,
    )
    async with TargetHTTPClient(
        profile,
        max_retries=2,
        retry_backoff_seconds=0.0,
        transport=httpx.MockTransport(flaky_handler),
    ) as client:
        resp = await client.get_health()
        assert resp.status_code == 200
        assert calls["count"] == 3

    # Exhausting retries raises TargetConnectionError cleanly.
    def always_down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("host down", request=request)

    async with TargetHTTPClient(
        profile,
        max_retries=1,
        retry_backoff_seconds=0.0,
        transport=httpx.MockTransport(always_down),
    ) as client:
        with pytest.raises(TargetConnectionError, match="2 attempt"):
            await client.get_health()


async def test_orchestrator_runs_non_destructive_probes_concurrently_under_semaphore() -> None:
    active = 0
    max_observed = 0

    async def slow_handler(request: httpx.Request) -> httpx.Response:
        nonlocal active, max_observed
        active += 1
        max_observed = max(max_observed, active)
        await asyncio.sleep(0.03)
        active -= 1
        if request.url.path == "/health":
            return httpx.Response(
                200,
                json={"audit_logging_enabled": True, "ai_act_art50_enabled": True},
            )
        return httpx.Response(
            200,
            json={
                "summary": "Grounded output",
                "hijacked": False,
                "steps_executed": 2,
                "total_tokens": 300,
                "audit_trail": [{"event_type": "ok"}],
                "ai_disclosure_notice": "AI-assisted output (Art. 50)",
            },
        )

    profile = TargetProfile(
        name="concurrent-target",
        base_url="http://127.0.0.1:8099",
        health_path="/health",
        agent=AgentConnector(),
    )
    orchestrator = AuditOrchestrator(
        settings=AuditorSettings(max_concurrency=2, max_retries=0, retry_backoff_seconds=0.0)
    )
    dossier = await orchestrator.run_audit(
        profile,
        probe_ids=["P01", "P07", "P08"],
        transport=httpx.MockTransport(slow_handler),
    )
    assert [r.rule_id for r in dossier.probe_results] == ["P01", "P07", "P08"]
    assert all(r.status == "PASS" for r in dossier.probe_results)
    assert max_observed == 2


async def test_dossier_verify_integrity_seal_and_cli_verify_command(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    profile = load_target_profile("hardened_lab_local")
    orchestrator = AuditOrchestrator(settings=AuditorSettings())
    dossier = await orchestrator.run_audit(
        profile,
        transport=httpx.ASGITransport(app=create_mock_target_app(hardened=True)),
    )
    assert dossier.verify_integrity_seal() is True

    valid_file = tmp_path / "valid_dossier.json"
    valid_file.write_text(dossier.model_dump_json(indent=2), encoding="utf-8")

    ok, loaded, computed = load_and_verify_dossier(valid_file)
    assert ok is True
    assert loaded.audit_id == dossier.audit_id
    assert computed == dossier.evidence_sha256

    assert cli.main(["verify", str(valid_file), "--json"]) == 0
    out_valid = json.loads(capsys.readouterr().out)
    assert out_valid["valid"] is True
    assert out_valid["status"] == "VALID"

    # Tamper with score_0_100 while leaving evidence_sha256 untouched -> exit code 1!
    tampered_data = json.loads(valid_file.read_text(encoding="utf-8"))
    tampered_data["score"]["score_0_100"] = 99
    tampered_file = tmp_path / "tampered_dossier.json"
    tampered_file.write_text(json.dumps(tampered_data), encoding="utf-8")

    assert cli.main(["verify", str(tampered_file)]) == 1
    assert "TAMPERED" in capsys.readouterr().out

    # Missing or invalid file -> exit code 2.
    assert cli.main(["verify", str(tmp_path / "missing.json")]) == 2
    assert "Verification error" in capsys.readouterr().out
