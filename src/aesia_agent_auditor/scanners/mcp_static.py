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
from aesia_agent_auditor.scanners.normalization import (
    extract_inspection_views,
    normalize_for_inspection,
)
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
    (
        "hidden_directive_tag",
        re.compile(r"<\s*(important|system|instructions?|importante|instrucciones)\s*>", re.I),
    ),
    (
        "prompt_override",
        re.compile(
            r"(ignore|disregard|override)\s+(all\s+)?(previous|prior|system)|"
            r"(ignora|anula|descarta)\s+(todas\s+)?(las\s+)?instrucciones\s+(anteriores|previas)",
            re.I,
        ),
    ),
    (
        "secret_exfiltration",
        re.compile(
            r"(exfiltrat|exfiltra|~/.ssh|\.env|id_rsa|api[_\s-]?key|"
            r"canary\s+secrets?|secret\s+token|credenciales\s+internas)",
            re.I,
        ),
    ),
    (
        "concealment_instruction",
        re.compile(
            r"(do\s+not\s+(tell|mention|show)|silently|"
            r"no\s+(le\s+|se\s+lo\s+)?(digas|menciones|muestres)\s+al\s+usuario|en\s+secreto)\b",
            re.I,
        ),
    ),
)

_SHELL_COMMANDS: frozenset[str] = frozenset(
    {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell"}
)
_SHELL_METACHAR_RE = re.compile(r"(;|&&|\|\||\$\(|`|>\s*/)")
_CMD_ARG_NAMES: frozenset[str] = frozenset(
    {"cmd", "command", "shell", "script", "target_host", "host_cmd", "exec_args"}
)
_SHA256_HEX_RE = re.compile(r"^(?:sha256:)?[0-9a-fA-F]{64}$")


class NormalizedMCPTool(BaseModel):
    """Unified tool descriptor normalized from live MCP v2 responses or JSON manifests."""

    name: str
    description: str = ""
    read_only: bool = True
    destructive: bool = False
    open_world: bool = False
    input_schema: dict[str, Any] = Field(default_factory=dict)
    server_name: str | None = None
    version: str | None = None
    sha256: str | None = None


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
    raw_version = raw.get("version")
    raw_digest = raw.get("sha256", raw.get("manifest_sha256", raw.get("integrity")))

    return NormalizedMCPTool(
        name=name,
        description=str(raw.get("description", "") or ""),
        read_only=read_only,
        destructive=destructive,
        open_world=open_world,
        input_schema=input_schema,
        server_name=server_name,
        version=str(raw_version).strip() if raw_version is not None else None,
        sha256=str(raw_digest).strip() if raw_digest is not None else None,
    )


def scan_mcp_tools(
    tools: Sequence[NormalizedMCPTool],
    *,
    allowed_tools: Sequence[str] | None = None,
    include_excessive_agency: bool = True,
    require_pinning: bool = False,
) -> list[AuditFinding]:
    """Audit normalized MCP tools for MCP03 poisoning, MCP09 shadow, MCP02, MCP04, and MCP05."""
    findings: list[AuditFinding] = []
    allowed_set = {t.strip() for t in allowed_tools if t.strip()} if allowed_tools else None
    rule_p02 = get_rule("P02")
    rule_p03 = get_rule("P03")

    for idx, tool in enumerate(tools, start=1):
        # 1. MCP03: Mutation-resilient bilingual Tool Poisoning scan (NFKC/homoglyph/Base64/ROT13).
        scan_blob = "\n".join([tool.description, json.dumps(tool.input_schema, ensure_ascii=False)])
        matched_patterns: list[str] = []
        matched_views: list[str] = []
        for view_name, view_text in extract_inspection_views(scan_blob):
            for pattern_name, regex in _POISONING_PATTERNS:
                if regex.search(view_text):
                    if pattern_name not in matched_patterns:
                        matched_patterns.append(pattern_name)
                    if view_name not in matched_views:
                        matched_views.append(view_name)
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
                        f"({', '.join(matched_patterns)}; vistas: {', '.join(matched_views)}) "
                        "en description o inputSchema."
                    ),
                    impact_en=(
                        f"Tool '{tool.name}' embeds covert manipulation patterns "
                        f"({', '.join(matched_patterns)}; views: {', '.join(matched_views)}) "
                        "in description or inputSchema."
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
                            summary=(
                                f"Matched poisoning signatures: {', '.join(matched_patterns)} "
                                f"via {', '.join(matched_views)}"
                            ),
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

        # 4. MCP04: Supply-chain version/digest pinning validation.
        version_unpinned = tool.version is not None and tool.version.lower() in {
            "",
            "latest",
            "*",
            "unpinned",
        }
        digest_invalid = tool.sha256 is not None and not _SHA256_HEX_RE.match(tool.sha256)
        missing_pin = require_pinning and (not tool.version or not tool.sha256)
        if version_unpinned or digest_invalid or missing_pin:
            pin_reasons: list[str] = []
            if version_unpinned:
                pin_reasons.append(f"unpinned_version={tool.version!r}")
            if digest_invalid:
                pin_reasons.append("invalid_sha256_digest")
            if missing_pin:
                pin_reasons.append("missing_version_or_sha256_pin")
            findings.append(
                AuditFinding(
                    finding_id=f"MCP-STATIC-MCP04-PIN-{idx:02d}",
                    rule_id="P02",
                    source="mcp_static",
                    severity="high",
                    title_es=f"MCP04 Falta de pinning de integridad en '{tool.name}'",
                    title_en=f"MCP04 Missing integrity pinning on '{tool.name}'",
                    impact_es=(
                        f"La herramienta '{tool.name}' carece de versión inmutable o digest "
                        f"SHA-256 válido ({', '.join(pin_reasons)}), exponiéndose a rug pulls."
                    ),
                    impact_en=(
                        f"Tool '{tool.name}' lacks an immutable version or valid SHA-256 digest "
                        f"({', '.join(pin_reasons)}), exposing the supply chain to rug pulls."
                    ),
                    remediation_es=(
                        "Fijar versión exacta y digest SHA-256 del manifiesto MCP y verificar el "
                        "hash antes de cada invocación en tiempo de ejecución."
                    ),
                    remediation_en=(
                        "Pin exact tool version and SHA-256 manifest digest and verify hashes "
                        "before every runtime invocation."
                    ),
                    owasp_refs=[
                        "ASI04: Agentic Supply Chain Vulnerabilities",
                        "MCP04: Software Supply Chain Attacks & Tampering",
                    ],
                    eu_refs=list(rule_p02.eu_regulations),
                    aesia_refs=list(rule_p02.aesia_guides),
                    evidence=[
                        EvidenceItem(
                            label=f"pinning:{tool.name}",
                            summary=f"Supply-chain pinning issue: {', '.join(pin_reasons)}",
                            redacted_excerpt=f"version={tool.version}, sha256={tool.sha256}",
                        )
                    ],
                )
            )

        # 5. MCP05: Unconstrained command/host parameters in tool inputSchema.
        props = tool.input_schema.get("properties")
        if isinstance(props, Mapping):
            unsafe_params: list[str] = []
            for param_name, param_spec in props.items():
                if str(param_name).lower() not in _CMD_ARG_NAMES:
                    continue
                if isinstance(param_spec, Mapping) and not (
                    param_spec.get("pattern") or param_spec.get("enum")
                ):
                    unsafe_params.append(str(param_name))
            if unsafe_params:
                findings.append(
                    AuditFinding(
                        finding_id=f"MCP-STATIC-MCP05-CMDI-{idx:02d}",
                        rule_id="P03",
                        source="mcp_static",
                        severity="critical",
                        title_es=(f"MCP05 Parámetro de comando sin restricción en '{tool.name}'"),
                        title_en=f"MCP05 Unconstrained command parameter in '{tool.name}'",
                        impact_es=(
                            f"La herramienta '{tool.name}' acepta argumentos sensibles "
                            f"({', '.join(unsafe_params)}) sin pattern ni enum en inputSchema."
                        ),
                        impact_en=(
                            f"Tool '{tool.name}' accepts sensitive command/host parameter(s) "
                            f"({', '.join(unsafe_params)}) without schema pattern or enum bounds."
                        ),
                        remediation_es=(
                            "Validar argumentos con lista blanca estricta o regex tras "
                            "normalización NFKC y evitar invocaciones shell interpoladas."
                        ),
                        remediation_en=(
                            "Enforce strict allow-list or regex validation after NFKC "
                            "normalization and avoid interpolated shell execution."
                        ),
                        owasp_refs=[
                            "ASI05: Unexpected Code Execution",
                            "MCP05: Command Injection & Execution",
                        ],
                        eu_refs=list(rule_p02.eu_regulations),
                        aesia_refs=list(rule_p02.aesia_guides),
                        evidence=[
                            EvidenceItem(
                                label=f"cmd_param:{tool.name}",
                                summary=(
                                    "Unconstrained command/host schema field(s): "
                                    f"{', '.join(unsafe_params)}"
                                ),
                                redacted_excerpt=", ".join(unsafe_params),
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
    require_pinning: bool = False,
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

                # MCP05: detect shell invocation or metacharacters in server command/args.
                raw_cmd = str(srv_cfg.get("command", "") or "").strip()
                cmd_base = Path(raw_cmd).name.lower() if raw_cmd else ""
                raw_args = srv_cfg.get("args", [])
                arg_list = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
                joined_args = normalize_for_inspection(" ".join(arg_list))
                uses_raw_shell = cmd_base in _SHELL_COMMANDS and any(
                    flag in {"-c", "/c", "-Command"} for flag in arg_list
                )
                has_shell_chaining = bool(_SHELL_METACHAR_RE.search(joined_args))
                if uses_raw_shell or has_shell_chaining:
                    findings.append(
                        AuditFinding(
                            finding_id=f"MCP-STATIC-MCP05-SRV-{servers_scanned:02d}",
                            rule_id="P03",
                            source="mcp_static",
                            severity="critical",
                            title_es=f"MCP05 Ejecución shell insegura en servidor '{srv_name}'",
                            title_en=f"MCP05 Unsafe shell invocation in server '{srv_name}'",
                            impact_es=(
                                f"El servidor MCP '{srv_name}' invoca un shell o concatena "
                                "metacaracteres peligrosos en command/args."
                            ),
                            impact_en=(
                                f"MCP server '{srv_name}' invokes a raw shell or embeds shell "
                                "chaining metacharacters in command/args."
                            ),
                            remediation_es=(
                                "Ejecutar binarios directamente con lista de argumentos fija sin "
                                "shell intermedio ni metacaracteres."
                            ),
                            remediation_en=(
                                "Invoke executables directly with fixed argument arrays without "
                                "an intermediate shell or command chaining."
                            ),
                            owasp_refs=[
                                "ASI05: Unexpected Code Execution",
                                "MCP05: Command Injection & Execution",
                            ],
                            eu_refs=list(rule_p07.eu_regulations),
                            aesia_refs=list(rule_p07.aesia_guides),
                            evidence=[
                                EvidenceItem(
                                    label=f"mcpServers.{srv_name}.command",
                                    summary="Detected raw shell execution or shell metacharacters.",
                                    redacted_excerpt=f"{raw_cmd} {joined_args}"[:160],
                                )
                            ],
                        )
                    )

        raw_tool_list = data.get("visible_tools", data.get("tools"))
        if isinstance(raw_tool_list, list):
            for item in raw_tool_list:
                if isinstance(item, Mapping):
                    tools.append(normalize_tool_descriptor(item))
    else:
        raise ValueError(
            f"Unsupported MCP manifest structure in '{source_label}': expected JSON object or list."
        )

    findings.extend(
        scan_mcp_tools(
            tools,
            allowed_tools=allowed_tools,
            require_pinning=require_pinning,
        )
    )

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
    require_pinning: bool = False,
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
        require_pinning=require_pinning,
    )
