"""Unit tests validating v0.3.0 PyPI packaging, native GitHub Action, and release workflow."""

import re
import tomllib
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_pyproject_pep621_metadata_and_clean_sdist_configuration() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]

    assert project["name"] == "aesia-agent-auditor"
    assert project["requires-python"] == ">=3.12"
    assert project["license"] == {"text": "MIT"}
    assert "ai-security" in project["keywords"]
    assert "eu-ai-act" in project["keywords"]
    assert "mcp-security" in project["keywords"]

    classifiers = set(project["classifiers"])
    assert "License :: OSI Approved :: MIT License" in classifiers
    assert "Programming Language :: Python :: 3.12" in classifiers
    assert "Programming Language :: Python :: 3.13" in classifiers
    assert "Topic :: Security" in classifiers

    urls = project["urls"]
    for key in ("Homepage", "Repository", "Documentation", "Changelog", "Issues"):
        assert key in urls and urls[key].startswith("https://github.com/alvarofdez95/")

    sdist_includes = pyproject["tool"]["hatch"]["build"]["targets"]["sdist"]["include"]
    assert "/src" in sdist_includes
    assert "/profiles" in sdist_includes
    assert "/README.md" in sdist_includes
    assert "/LICENSE" in sdist_includes
    assert not any("PLAN_MEJORA" in entry or "tests" in entry for entry in sdist_includes)


def test_native_github_action_schema_outputs_and_injection_safety() -> None:
    action_path = REPO_ROOT / "action.yml"
    assert action_path.is_file(), "Missing root action.yml for GitHub Action packaging"

    parsed = yaml.safe_load(action_path.read_text(encoding="utf-8"))
    assert parsed["runs"]["using"] == "composite"
    assert parsed["branding"]["icon"] == "shield"

    required_inputs = {
        "mode",
        "manifest",
        "allowed-tools",
        "require-pinning",
        "target",
        "url",
        "safe-mode",
        "allow-destructive",
        "mutations",
        "fail-on",
        "lang",
        "output-dir",
        "upload-sarif",
    }
    assert required_inputs.issubset(set(parsed["inputs"].keys()))
    assert parsed["inputs"]["safe-mode"]["default"] == "true"

    required_outputs = {
        "score",
        "grade",
        "findings-count",
        "sha256-seal",
        "sarif-file",
        "html-file",
        "junit-file",
        "json-file",
    }
    assert required_outputs.issubset(set(parsed["outputs"].keys()))

    steps = parsed["runs"]["steps"]
    uses_list = [str(step.get("uses", "")) for step in steps]
    assert "github/codeql-action/upload-sarif@v3" in uses_list

    # Prevent script injection: never interpolate inputs directly in shell run blocks.
    input_interpolation_re = re.compile(r"\$\{\{\s*inputs\.")
    for step in steps:
        run_script = step.get("run")
        if isinstance(run_script, str):
            assert not input_interpolation_re.search(run_script), (
                f"Direct inputs interpolation found in action.yml run step: {step.get('name')}"
            )


def test_release_workflow_supports_oidc_pypi_multiarch_ghcr_and_github_release() -> None:
    release_path = REPO_ROOT / ".github" / "workflows" / "release.yml"
    assert release_path.is_file(), "Missing .github/workflows/release.yml"

    parsed = yaml.safe_load(release_path.read_text(encoding="utf-8"))
    jobs = parsed["jobs"]
    assert {"build-and-verify-dist", "publish-ghcr", "publish-pypi", "github-release"}.issubset(
        set(jobs.keys())
    )

    pypi_job = jobs["publish-pypi"]
    assert pypi_job["permissions"]["id-token"] == "write"
    assert pypi_job["environment"]["name"] == "pypi"
    pypi_uses = [str(step.get("uses", "")) for step in pypi_job["steps"]]
    assert "pypa/gh-action-pypi-publish@release/v1" in pypi_uses
    # Ensure OIDC Trusted Publishing only (no static PYPI_API_TOKEN secret required).
    assert "PYPI_API_TOKEN" not in release_path.read_text(encoding="utf-8")

    ghcr_job = jobs["publish-ghcr"]
    assert ghcr_job["permissions"]["packages"] == "write"
    ghcr_text = yaml.safe_dump(ghcr_job)
    assert "linux/amd64,linux/arm64" in ghcr_text
    assert "ghcr.io/" in ghcr_text

    release_runs = "\n".join(str(step.get("run", "")) for step in jobs["github-release"]["steps"])
    assert '-R "${GITHUB_REPOSITORY}"' in release_runs
