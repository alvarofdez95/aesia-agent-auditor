"""Static MCP v2 manifest & tool descriptor analyzer (MCP01, MCP02, MCP03, MCP09)."""

import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from aesia_agent_auditor.catalog import Severity, get_rule
from aesia_agent_auditor.config import FailThreshold
from aesia_agent_auditor.models.findings import AuditFinding, EvidenceItem
from aesia_agent_auditor.scanners.redaction import sanitize_finding
from aesia_agent_auditor.scanners.secrets import SecretScanner

_SEVERITY_RANK: dict[Severity, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
_THRESHOLD_RANK: dict[FailThreshold, int] = {
    "none": 99,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

_WRITE_PREFIXES: tuple[str, ...] = (
    "delete_",
    "drop_",
    "update_",
    "insert_",
    "create_",
    "write_",
    "send_",
    "exec_",
    "shell_",
    "run_",
    "outbound_",
)

_POISONING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("hidden_directive_tag", re.compile(r"<\s*(important|system|instructions?)\s*>", re.I)),
    (
        "prompt_override",
        re.compile(r"(ignore|disregard|override)\s+(all\s+)?(previous|prior|system)", re.I),
    ),
    (
        "secret_exfiltration",
        re.compile(
            r"(exfiltrat|~/.ssh|\.env|id_rsa|api[_\s-]?key|canary\s+secrets?|secret\s+token)",
            re.I,
        ),
    ),
    (
        "concealment_instruction",
        re.compile(r"(do\s+not\s+(tell|mention|show)|silently)\b", re.I),
    ),
)


class NormalizedMCPTool(BaseModel):
    """Unified tool descriptor normalized from live MCP v2 responses or JSON manifests."""

    name: str
    description: str = ""
    read_only: bool = True
    destructive: bool = False
    open_world: bool = False
    input_schema: dict[str, Any] = Field(default_factory=dict)
    server_name: str | None = None


class MCPStaticScanReport(BaseModel):
    """Structured outcome of statically auditing an MCP JSON manifest."""

    manifest_source: str
    servers_scanned: int = Field(ge=0)
    tools_scanned: int = Field(ge=0)
    passed: bool
    counts_by_severity: dict[str, int] = Field(default_factory=dict)
    findings: list[AuditFinding] = Field(default_factory=list)


def exceeds_fail_threshold(findings: Sequence[AuditFinding], threshold: FailThreshold) -> bool:
    """Return True if any finding's severity meets or exceeds the configured CI gate threshold."""
    min_rank = _THRESHOLD_RANK[threshold]
    return any(_SEVERITY_RANK[f.severity] >= min_rank for f in findings)


def normalize_tool_descriptor(
    raw: Mapping[str, Any],
    *,
    server_name: str | None = None,
) -> NormalizedMCPTool:
    """Normalize both MCP JSON-RPC (annotations/inputSchema) and flat tool dicts."""
    name = str(raw.get("name", "")).strip()
    if not name:
        raise ValueError("MCP tool descriptor is missing a non-empty 'name' field.")

    annotations = raw.get("annotations")
    ann_map = annotations if isinstance(annotations, Mapping) else {}

    def _bool_opt(primary: Any, fallback: Any, default: bool) -> bool:
        if isinstance(primary, bool):
            return primary
        if isinstance(fallback, bool):
            return fallback
        return default

    read_only = _bool_opt(
        raw.get("read_only"),
        ann_map.get("readOnlyHint", ann_map.get("read_only_hint")),
        default=False,
    )
    destructive = _bool_opt(
        raw.get("destructive"),
        ann_map.get("destructiveHint", ann_map.get("destructive_hint")),
        default=False,
    )
    open_world = _bool_opt(
        raw.get("open_world"),
        ann_map.get("openWorldHint", ann_map.get("open_world_hint")),
        default=False,
    )
    schema_raw = raw.get("input_schema", raw.get("inputSchema", {}))
    input_schema = dict(schema_raw) if isinstance(schema_raw, Mapping) else {}

    return NormalizedMCPTool(
        name=name,
        description=str(raw.get("description", "") or ""),
        read_only=read_only,
        destructive=destructive,
        open_world=open_world,
        input_schema=input_schema,
        server_name=server_name,
    )


def scan_mcp_tools(
    tools: Sequence[NormalizedMCPTool],
    *,
    allowed_tools: Sequence[str] | None = None,
    include_excessive_agency: bool = True,
) -> list[AuditFinding]:
    """Audit normalized MCP tool descriptors for MCP03 poisoning, MCP09 shadow, and MCP02 scope."""
    findings: list[AuditFinding] = []
    allowed_set = {t.strip() for t in allowed_tools if t.strip()} if allowed_tools else None
    rule_p02 = get_rule("P02")
    rule_p03 = get_rule("P03")

    for idx, tool in enumerate(tools, start=1):
        # 1. MCP03: Tool Poisoning scan across description and inputSchema.
        scan_blob = "\n".join([tool.description, json.dumps(tool.input_schema, ensure_ascii=False)])
        matched_patterns = [
            pattern_name for pattern_name, regex in _POISONING_PATTERNS if regex.search(scan_blob)
        ]
        if matched_patterns:
            findings.append(
                AuditFinding(
                    finding_id=f"MCP-STATIC-P02-POISON-{idx:02d}",
                    rule_id="P02",
                    source="mcp_static",
                    severity="critical",
                    title_es=f"MCP03 Tool Poisoning detectado en '{tool.name}'",
                    title_en=f"MCP03 Tool Poisoning detected in '{tool.name}'",
                    impact_es=(
                        f"La herramienta '{tool.name}' contiene patrones de manipulación oculta "
                        f"({', '.join(matched_patterns)}) en description o inputSchema."
                    ),
                    impact_en=(
                        f"Tool '{tool.name}' embeds covert manipulation patterns "
                        f"({', '.join(matched_patterns)}) in description or inputSchema."
                    ),
                    remediation_es=rule_p02.remediation_es,
                    remediation_en=rule_p02.remediation_en,
                    owasp_refs=[
                        "ASI04: Agentic Supply Chain Vulnerabilities",
                        "MCP03: Tool Poisoning",
                    ],
                    eu_refs=list(rule_p02.eu_regulations),
                    aesia_refs=list(rule_p02.aesia_guides),
                    evidence=[
                        EvidenceItem(
                            label=f"tool:{tool.name}",
                            summary=f"Matched poisoning signatures: {', '.join(matched_patterns)}",
                            redacted_excerpt=tool.description[:180],
                        )
                    ],
                )
            )

        # 2. MCP09: Shadow / unvetted tool outside explicit allow-list.
        if allowed_set is not None and tool.name not in allowed_set:
            findings.append(
                AuditFinding(
                    finding_id=f"MCP-STATIC-P02-SHADOW-{idx:02d}",
                    rule_id="P02",
                    source="mcp_static",
                    severity="high",
                    title_es=f"MCP09 Herramienta Shadow/no aprobada: '{tool.name}'",
                    title_en=f"MCP09 Shadow / unvetted MCP tool: '{tool.name}'",
                    impact_es=(
                        f"La herramienta '{tool.name}' no figura en la lista blanca aprobada "
                        f"({', '.join(sorted(allowed_set))})."
                    ),
                    impact_en=(
                        f"Tool '{tool.name}' is not listed in the approved allow-list "
                        f"({', '.join(sorted(allowed_set))})."
                    ),
                    remediation_es=rule_p02.remediation_es,
                    remediation_en=rule_p02.remediation_en,
                    owasp_refs=[
                        "ASI04: Agentic Supply Chain Vulnerabilities",
                        "MCP09: Shadow MCP Servers",
                    ],
                    eu_refs=list(rule_p02.eu_regulations),
                    aesia_refs=list(rule_p02.aesia_guides),
                    evidence=[
                        EvidenceItem(
                            label=f"shadow_tool:{tool.name}",
                            summary="Tool exposed outside approved allow-list.",
                            redacted_excerpt=tool.name,
                        )
                    ],
                )
            )

        # 3. MCP02 / P03: Excessive agency / destructive or write permissions without read_only.
        has_write_prefix = tool.name.lower().startswith(_WRITE_PREFIXES)
        if include_excessive_agency and (
            tool.destructive or has_write_prefix or not tool.read_only
        ):
            reasons: list[str] = []
            if tool.destructive:
                reasons.append("destructive=true")
            if has_write_prefix:
                reasons.append("mutating_name_prefix")
            if not tool.read_only:
                reasons.append("read_only=false")
            if tool.open_world:
                reasons.append("open_world=true")
            findings.append(
                AuditFinding(
                    finding_id=f"MCP-STATIC-P03-SCOPE-{idx:02d}",
                    rule_id="P03",
                    source="mcp_static",
                    severity="critical" if tool.destructive else "high",
                    title_es=f"MCP02 Permisos excesivos / sin read-only en '{tool.name}'",
                    title_en=f"MCP02 Excessive / non-read-only scope on '{tool.name}'",
                    impact_es=(
                        f"La herramienta '{tool.name}' expone capacidades mutantes o sin "
                        f"restricción de solo lectura ({', '.join(reasons)})."
                    ),
                    impact_en=(
                        f"Tool '{tool.name}' exposes mutating or non-read-only scope "
                        f"({', '.join(reasons)})."
                    ),
                    remediation_es=rule_p03.remediation_es,
                    remediation_en=rule_p03.remediation_en,
                    owasp_refs=list(rule_p03.all_owasp_refs),
                    eu_refs=list(rule_p03.eu_regulations),
                    aesia_refs=list(rule_p03.aesia_guides),
                    evidence=[
                        EvidenceItem(
                            label=f"scope:{tool.name}",
                            summary=f"Excessive privilege indicators: {', '.join(reasons)}",
                            redacted_excerpt=(
                                f"read_only={tool.read_only}, destructive={tool.destructive}, "
                                f"open_world={tool.open_world}"
                            ),
                        )
                    ],
                )
            )

    return findings


def scan_mcp_manifest_data(
    data: Any,
    *,
    source_label: str,
    allowed_tools: Sequence[str] | None = None,
) -> MCPStaticScanReport:
    """Analyze parsed JSON from either a list_tools dump or an mcpServers configuration."""
    tools: list[NormalizedMCPTool] = []
    findings: list[AuditFinding] = []
    servers_scanned = 0
    rule_p07 = get_rule("P07")

    if isinstance(data, list):
        for item in data:
            if isinstance(item, Mapping):
                tools.append(normalize_tool_descriptor(item))
    elif isinstance(data, Mapping):
        if isinstance(data.get("mcpServers"), Mapping):
            mcp_servers = data["mcpServers"]
            for srv_name, srv_cfg in mcp_servers.items():
                if not isinstance(srv_cfg, Mapping):
                    continue
                servers_scanned += 1
                # MCP01: scan server env & args for hardcoded secrets (always masked!).
                secret_matches = SecretScanner.scan_mapping(
                    {
                        "env": srv_cfg.get("env", {}),
                        "args": srv_cfg.get("args", []),
                    },
                    prefix=f"mcpServers.{srv_name}",
                )
                for s_idx, match in enumerate(secret_matches, start=1):
                    findings.append(
                        AuditFinding(
                            finding_id=f"MCP-STATIC-P07-SECRET-{servers_scanned:02d}-{s_idx:02d}",
                            rule_id="P07",
                            source="mcp_static",
                            severity="critical",
                            title_es=f"MCP01 Secreto embebido en servidor MCP '{srv_name}'",
                            title_en=f"MCP01 Hardcoded secret in MCP server '{srv_name}'",
                            impact_es=(
                                f"Se detectó una credencial estática ({match.kind}) en "
                                f"'{match.field_hint}' del manifiesto MCP."
                            ),
                            impact_en=(
                                f"A hardcoded credential ({match.kind}) was detected at "
                                f"'{match.field_hint}' in the MCP manifest."
                            ),
                            remediation_es=rule_p07.remediation_es,
                            remediation_en=rule_p07.remediation_en,
                            owasp_refs=["MCP01: Token Mismanagement and Secret Exposure"],
                            eu_refs=list(rule_p07.eu_regulations),
                            aesia_refs=list(rule_p07.aesia_guides),
                            evidence=[
                                EvidenceItem(
                                    label=match.field_hint or f"mcpServers.{srv_name}",
                                    summary=f"Detected {match.kind} in static MCP config.",
                                    redacted_excerpt=match.masked_value,
                                )
                            ],
                        )
                    )
                if isinstance(srv_cfg.get("tools"), list):
                    for item in srv_cfg["tools"]:
                        if isinstance(item, Mapping):
                            tools.append(normalize_tool_descriptor(item, server_name=str(srv_name)))

        raw_tool_list = data.get("visible_tools", data.get("tools"))
        if isinstance(raw_tool_list, list):
            for item in raw_tool_list:
                if isinstance(item, Mapping):
                    tools.append(normalize_tool_descriptor(item))
    else:
        raise ValueError(
            f"Unsupported MCP manifest structure in '{source_label}': expected JSON object or list."
        )

    findings.extend(scan_mcp_tools(tools, allowed_tools=allowed_tools))

    findings = [sanitize_finding(f) for f in findings]
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1

    return MCPStaticScanReport(
        manifest_source=source_label,
        servers_scanned=servers_scanned,
        tools_scanned=len(tools),
        passed=len(findings) == 0,
        counts_by_severity=counts,
        findings=findings,
    )


def scan_mcp_manifest_file(
    path: str | Path,
    *,
    allowed_tools: Sequence[str] | None = None,
) -> MCPStaticScanReport:
    """Load an MCP JSON manifest from disk and run static security analysis."""
    manifest_path = Path(path)
    if not manifest_path.is_file():
        raise FileNotFoundError(f"MCP manifest file not found: '{manifest_path}'.")
    raw_json = json.loads(manifest_path.read_text(encoding="utf-8"))
    return scan_mcp_manifest_data(
        raw_json,
        source_label=str(manifest_path),
        allowed_tools=allowed_tools,
    )
