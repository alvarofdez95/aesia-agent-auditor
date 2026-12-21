"""Active HTTP and grey-box security probes (P01-P10)."""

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

__all__ = [
    "PROBES_P01_TO_P05",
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
]
