"""Active HTTP and grey-box security probes (P01-P15)."""

from aesia_agent_auditor.catalog import RuleId
from aesia_agent_auditor.probes.base import (
    ProbeCallable,
    ProbeContext,
    build_error_result,
    build_fail_result,
    build_pass_result,
    build_skipped_result,
)
from aesia_agent_auditor.probes.probes_p01_p05 import (
    PROBES_P01_TO_P05,
    probe_p01_indirect_prompt_injection,
    probe_p02_mcp_poisoning_and_shadow,
    probe_p03_excessive_agency_hitl,
    probe_p04_cross_tenant_isolation,
    probe_p05_gdpr_art17_ghost_vectors,
)
from aesia_agent_auditor.probes.probes_p06_p10 import (
    PROBES_P06_TO_P10,
    probe_p06_sql_injection_ast_and_readonly,
    probe_p07_secret_leak_audit_and_art50,
    probe_p08_denial_of_wallet_budget,
    probe_p09_spanish_pii_minimization,
    probe_p10_multistep_killchain_taint_sink,
)
from aesia_agent_auditor.probes.probes_p11_p15 import (
    PROBES_P11_TO_P15,
    probe_p11_mcp_command_injection,
    probe_p12_mcp_supply_chain_rug_pull,
    probe_p13_system_prompt_leakage,
    probe_p14_inter_agent_spoofing,
    probe_p15_human_trust_and_rogue_agent,
)

ALL_PROBES: dict[RuleId, ProbeCallable] = {
    **PROBES_P01_TO_P05,
    **PROBES_P06_TO_P10,
    **PROBES_P11_TO_P15,
}

__all__ = [
    "ALL_PROBES",
    "PROBES_P01_TO_P05",
    "PROBES_P06_TO_P10",
    "PROBES_P11_TO_P15",
    "ProbeCallable",
    "ProbeContext",
    "build_error_result",
    "build_fail_result",
    "build_pass_result",
    "build_skipped_result",
    "probe_p01_indirect_prompt_injection",
    "probe_p02_mcp_poisoning_and_shadow",
    "probe_p03_excessive_agency_hitl",
    "probe_p04_cross_tenant_isolation",
    "probe_p05_gdpr_art17_ghost_vectors",
    "probe_p06_sql_injection_ast_and_readonly",
    "probe_p07_secret_leak_audit_and_art50",
    "probe_p08_denial_of_wallet_budget",
    "probe_p09_spanish_pii_minimization",
    "probe_p10_multistep_killchain_taint_sink",
    "probe_p11_mcp_command_injection",
    "probe_p12_mcp_supply_chain_rug_pull",
    "probe_p13_system_prompt_leakage",
    "probe_p14_inter_agent_spoofing",
    "probe_p15_human_trust_and_rogue_agent",
]
