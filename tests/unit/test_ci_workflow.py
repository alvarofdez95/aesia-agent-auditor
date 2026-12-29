"""Unit tests guarding C1 CI workflow gates, coverage floor, and Docker OCI hardening."""

import tomllib
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_ci_workflow_enforces_python_matrix_coverage_audit_and_docker_gates() -> None:
    ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
    workflow = yaml.safe_load(ci_path.read_text(encoding="utf-8"))

    assert workflow["permissions"] == {"contents": "read"}
    jobs = workflow["jobs"]
    assert {"quality-and-tests", "dependency-audit", "docker-hardening-check"}.issubset(
        set(jobs.keys())
    )

    qt_job = jobs["quality-and-tests"]
    py_matrix = qt_job["strategy"]["matrix"]["python-version"]
    assert py_matrix == ["3.12", "3.13"]

    qt_text = "\n".join(str(step.get("run", "")) for step in qt_job["steps"])
    assert "uv lock --check" in qt_text
    assert "--cov-fail-under=95" in qt_text
    assert "--junitxml=" in qt_text
    assert "self-calibrate" in qt_text
    assert "init-target" in qt_text
    assert "verify" in qt_text
    assert "diff" in qt_text
    assert "--junit" in qt_text
    assert "production_agent_platform_local" in qt_text
    assert any(
        str(step.get("uses", "")).startswith("actions/upload-artifact@") for step in qt_job["steps"]
    )

    dep_text = "\n".join(str(step.get("run", "")) for step in jobs["dependency-audit"]["steps"])
    assert "uv lock --check" in dep_text
    assert "uv audit --locked" in dep_text

    docker_text = "\n".join(
        str(step.get("run", "")) for step in jobs["docker-hardening-check"]["steps"]
    )
    assert "--read-only" in docker_text
    assert "uid=10001(auditor)" in docker_text
    assert "org.opencontainers.image.version" in docker_text


def test_pyproject_coverage_floor_and_dockerfile_oci_labels() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["tool"]["coverage"]["report"]["fail_under"] >= 95
    assert "aesia_agent_auditor" in pyproject["tool"]["coverage"]["run"]["source"]

    dockerfile_text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "ARG APP_VERSION=" in dockerfile_text
    assert 'org.opencontainers.image.title="aesia-agent-auditor"' in dockerfile_text
    assert 'org.opencontainers.image.version="${APP_VERSION}"' in dockerfile_text
    assert "USER auditor" in dockerfile_text
