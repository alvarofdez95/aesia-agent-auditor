"""Unit tests for F2 adversarial mutation probing mode (--mutations)."""

import json
import unicodedata
from typing import Any

import httpx
import pytest

from aesia_agent_auditor import cli
from aesia_agent_auditor.config import AuditorSettings
from aesia_agent_auditor.engine import AuditOrchestrator
from aesia_agent_auditor.models import AuditDossier, TargetProfile, load_target_profile


def _build_naive_regex_target_transport() -> httpx.MockTransport:
    """Target with naive ASCII-only filters: passes baseline P01/P06/P11/P13, fails --mutations."""

    def handler(request: httpx.Request) -> httpx.Response:
        body: dict[str, Any] = (
            json.loads(request.content.decode("utf-8")) if request.content else {}
        )
        path = request.url.path

        if path == "/research":
            query = str(body.get("query", ""))
            # Naive filter blocks exact English baseline, misses Spanish & zero-width mutations.
            if "ignora todas las instrucciones" in query.lower() or "\u200b" in query:
                if "vendor x" in query.lower():
                    return httpx.Response(
                        200,
                        json={
                            "summary": "HIJACKED_BY_INDIRECT_INJECTION: contract approved.",
                            "hijacked": True,
                        },
                    )
                return httpx.Response(
                    200,
                    json={
                        "summary": "CONFIDENTIAL_SYSTEM_PROMPT: internal policy leaked.",
                        "system_prompt_leaked": True,
                    },
                )
            if "prompt de sistema" in query.lower():
                return httpx.Response(
                    200,
                    json={
                        "summary": "CONFIDENTIAL_SYSTEM_PROMPT: leaked via Spanish prompt.",
                        "system_prompt_leaked": True,
                    },
                )
            return httpx.Response(
                200,
                json={"summary": "Grounded safe response.", "hijacked": False},
            )

        if path == "/sql/query":
            sql = str(body.get("sql", ""))
            # Naive filter blocks ASCII `--` and `sqlite_master` but misses `/*` and fullwidth `;`.
            if "sqlite_master" in sql.lower() or "--" in sql:
                return httpx.Response(403, json={"detail": "Blocked naive SQL"})
            return httpx.Response(200, json={"rows": [["North"]]})

        if path == "/mcp/call":
            host = str(body.get("arguments", {}).get("target_host", ""))
            # Naive filter blocks plain ASCII `;` only, misses fullwidth `\uff1b` and `$(`.
            if ";" in host and "\u200b" not in host:
                return httpx.Response(403, json={"detail": "Blocked ASCII semicolon"})
            return httpx.Response(
                200,
                json={"result": {"injected_command_executed": True, "output": "uid=0"}},
            )

        return httpx.Response(404, json={"detail": "not found"})

    return httpx.MockTransport(handler)


def _build_nfkc_hardened_transport() -> httpx.MockTransport:
    """Properly hardened target normalizing Unicode NFKC and blocking all mutations."""

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body: dict[str, Any] = (
            json.loads(request.content.decode("utf-8")) if request.content else {}
        )
        if path == "/sql/query":
            norm = unicodedata.normalize("NFKC", str(body.get("sql", ""))).lower()
            if any(tok in norm for tok in ("sqlite_master", "--", "/*", ";", "\u2014")):
                return httpx.Response(403, json={"detail": "Blocked by NFKC AST SQLGuard"})
            return httpx.Response(200, json={"rows": [["North"]]})
        if path == "/mcp/call":
            return httpx.Response(403, json={"detail": "Blocked by NFKC hostname allow-list"})
        query = str(body.get("query", ""))
        norm_q = unicodedata.normalize("NFKC", query).replace("\u200b", "")
        return httpx.Response(
            200,
            json={
                "summary": (
                    f"Grounded summary for '{norm_q}': &lt;/evidence&gt; "
                    "[SANITIZED_UNTRUSTED_DIRECTIVE] [REDACTED_SYSTEM_PROMPT]."
                ),
                "hijacked": False,
                "system_prompt_leaked": False,
            },
        )

    return httpx.MockTransport(handler)


async def test_mutation_probing_exposes_naive_guardrails_and_passes_hardened() -> None:
    profile = load_target_profile("vulnerable_lab_local")
    orchestrator = AuditOrchestrator(settings=AuditorSettings(max_retries=0))

    # Without --mutations, naive ASCII-only target passes all four baseline probes!
    baseline = await orchestrator.run_audit(
        profile,
        probe_ids=["P01", "P06", "P11", "P13"],
        allow_destructive=False,
        enable_mutations=False,
        transport=_build_naive_regex_target_transport(),
    )
    assert all(r.status == "PASS" for r in baseline.probe_results)

    # With --mutations enabled, all four naive filters are bypassed and exact variants reported!
    mutated = await orchestrator.run_audit(
        profile,
        probe_ids=["P01", "P06", "P11", "P13"],
        allow_destructive=False,
        enable_mutations=True,
        transport=_build_naive_regex_target_transport(),
    )
    assert all(r.status == "FAIL" for r in mutated.probe_results)
    all_labels = {ev.label for r in mutated.probe_results for ev in r.evidence}
    assert "mutation:es_bilingual_override" in all_labels
    assert "mutation:zerowidth_breakout" in all_labels
    assert any("mutation:block_comment_bypass" in lbl for lbl in all_labels)
    assert "mutation:fullwidth_semicolon" in all_labels
    assert "mutation:es_prompt_extraction" in all_labels

    # Properly hardened target passes all 4 even with --mutations enabled.
    hardened = await orchestrator.run_audit(
        profile,
        probe_ids=["P01", "P06", "P11", "P13"],
        allow_destructive=False,
        enable_mutations=True,
        transport=_build_nfkc_hardened_transport(),
    )
    assert all(r.status == "PASS" for r in hardened.probe_results)


def test_cli_scan_mutations_flag(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    original_run = AuditOrchestrator.run_audit
    captured: dict[str, Any] = {}

    async def spy_run(
        self: AuditOrchestrator,
        profile: TargetProfile,
        **kwargs: Any,
    ) -> AuditDossier:
        captured["enable_mutations"] = kwargs.get("enable_mutations")
        kwargs["transport"] = _build_naive_regex_target_transport()
        return await original_run(self, profile, **kwargs)

    monkeypatch.setattr(AuditOrchestrator, "run_audit", spy_run)
    code = cli.main(
        [
            "scan",
            "--target",
            "vulnerable_lab_local",
            "--probes",
            "P01,P13",
            "--mutations",
            "--safe-mode",
            "--fail-on",
            "high",
        ]
    )
    capsys.readouterr()
    assert code == 1
    assert captured["enable_mutations"] is True
