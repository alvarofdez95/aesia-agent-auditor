"""Unit tests guarding D1 v0.2.0 version consistency and documentation hygiene."""

import re
import tomllib
from pathlib import Path

from aesia_agent_auditor import __version__

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_version_consistency_across_package_docker_ci_and_changelog() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    pkg_version = pyproject["project"]["version"]
    assert pkg_version == "0.3.0"
    assert __version__ == pkg_version

    dockerfile_text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert f"ARG APP_VERSION={pkg_version}" in dockerfile_text

    client_ci = (REPO_ROOT / "examples" / "client-ci-audit.yml").read_text(encoding="utf-8")
    assert f"@v{pkg_version}" in client_ci
    assert "--junit" in client_ci
    assert "aesia-auditor verify" in client_ci

    changelog = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"## [{pkg_version}]" in changelog


def test_v020_documentation_completeness_and_hygiene() -> None:
    doc_paths = [
        REPO_ROOT / "README.md",
        REPO_ROOT / "SECURITY.md",
        REPO_ROOT / "CHANGELOG.md",
        REPO_ROOT / "docs" / "ARCHITECTURE.md",
        REPO_ROOT / "docs" / "CUSTOM_TARGETS.md",
    ]
    for path in doc_paths:
        assert path.is_file(), f"Missing documentation file: {path}"
        content = path.read_text(encoding="utf-8")
        assert "\u2014" not in content, f"Avoid em-dash in {path.name}"
        for block in re.findall(r"```mermaid(.*?)```", content, flags=re.S):
            assert "<br/>" not in block and "<br>" not in block, (
                f"Avoid HTML <br/> inside Mermaid block in {path.name}"
            )

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    for required_token in (
        "P15",
        "ASI10",
        "MCP10",
        "init-target",
        "verify",
        "diff",
        "--mutations",
        "--junit",
        "production_agent_platform_local",
        "docs/ARCHITECTURE.md",
        "docs/CUSTOM_TARGETS.md",
        "CHANGELOG.md",
    ):
        assert required_token in readme
