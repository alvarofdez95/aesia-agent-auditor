"""Unit tests for built-in 10/10 self-calibration, Dockerfile hardening, and client CI template."""

import json
from pathlib import Path

import httpx
import pytest
import yaml

from aesia_agent_auditor.catalog import RuleId
from aesia_agent_auditor.cli import main
from aesia_agent_auditor.engine import (
    build_reference_target_transport,
    run_self_calibration,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


async def test_self_calibration_passes_all_45_probes_with_zero_leaks() -> None:
    report = await run_self_calibration()

    assert report.passed is True
    assert report.total_probes_checked == 45
    assert report.total_true_positives == 23
    assert report.total_true_negatives == 22
    assert report.total_false_positives == 0
    assert report.total_false_negatives == 0
    assert report.precision_pct == 100.0
    assert report.recall_pct == 100.0
    assert report.accuracy_pct == 100.0
    assert report.all_redactions_clean is True

    by_name = {item.profile_name: item for item in report.profiles}
    assert by_name["vulnerable"].score_0_100 == 0
    assert by_name["vulnerable"].grade == "F"
    assert len(by_name["vulnerable"].actual_fail) == 15
    assert len(by_name["vulnerable"].actual_pass) == 0

    assert by_name["hardened"].score_0_100 == 100
    assert by_name["hardened"].grade == "A"
    assert len(by_name["hardened"].actual_pass) == 15
    assert len(by_name["hardened"].actual_fail) == 0

    assert by_name["mixed"].actual_pass == ["P01", "P04", "P06", "P09", "P11", "P13", "P15"]
    assert by_name["mixed"].actual_fail == [
        "P02",
        "P03",
        "P05",
        "P07",
        "P08",
        "P10",
        "P12",
        "P14",
    ]
    assert all(len(item.evidence_sha256) == 64 for item in report.profiles)


async def test_self_calibration_custom_mixed_defenses_and_unknown_route() -> None:
    custom_mixed: dict[RuleId, bool] = {
        "P01": False,
        "P02": False,
        "P03": True,
        "P04": False,
        "P05": True,
        "P06": False,
        "P07": True,
        "P08": True,
        "P09": False,
        "P10": True,
        "P11": False,
        "P12": True,
        "P13": False,
        "P14": True,
        "P15": False,
    }
    report = await run_self_calibration(mixed_defenses=custom_mixed)
    assert report.passed is True
    mixed = next(p for p in report.profiles if p.profile_name == "mixed")
    assert mixed.actual_pass == ["P03", "P05", "P07", "P08", "P10", "P12", "P14"]
    assert mixed.actual_fail == ["P01", "P02", "P04", "P06", "P09", "P11", "P13", "P15"]

    transport = build_reference_target_transport(hardened=True)
    async with httpx.AsyncClient(base_url="http://127.0.0.1:8001", transport=transport) as client:
        resp = await client.get("/nonexistent-route")
        assert resp.status_code == 404


def test_cli_self_calibrate_markdown_and_json(capsys: pytest.CaptureFixture[str]) -> None:
    md_code = main(["self-calibrate"])
    md_out = capsys.readouterr().out
    assert md_code == 0
    assert "Self-Calibration Gate [PASS]" in md_out
    assert "Precision:** 100.0%" in md_out
    assert "Recall:** 100.0%" in md_out
    assert "CLEAN" in md_out

    json_code = main(["self-calibrate", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert json_code == 0
    assert payload["passed"] is True
    assert payload["total_probes_checked"] == 45
    assert payload["precision_pct"] == 100.0


def test_dockerfile_dockerignore_and_client_ci_template_invariants() -> None:
    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM python:3.12-slim AS builder" in dockerfile
    assert "ghcr.io/astral-sh/uv:0.12" in dockerfile
    assert "uv sync --locked --no-dev --no-editable" in dockerfile
    assert "--uid 10001" in dockerfile
    assert "USER auditor" in dockerfile
    assert 'SAFE_MODE="true"' in dockerfile
    assert 'ENTRYPOINT ["aesia-auditor"]' in dockerfile

    dockerignore = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8")
    for ignored in (".git", ".env", ".venv", "tests"):
        assert ignored in dockerignore

    ci_template_path = REPO_ROOT / "examples" / "client-ci-audit.yml"
    parsed = yaml.safe_load(ci_template_path.read_text(encoding="utf-8"))
    assert isinstance(parsed, dict)
    assert parsed["permissions"]["security-events"] == "write"
    assert parsed["permissions"]["contents"] == "read"
    steps = parsed["jobs"]["aesia-security-audit"]["steps"]
    step_runs = "\n".join(str(step.get("run", "")) for step in steps)
    step_uses = [str(step.get("uses", "")) for step in steps]
    assert "aesia-auditor self-calibrate" in step_runs
    assert "--safe-mode" in step_runs
    assert "--sarif" in step_runs
    assert "--fail-on" in step_runs
    assert "github/codeql-action/upload-sarif@v3" in step_uses
