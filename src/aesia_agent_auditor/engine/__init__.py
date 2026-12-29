"""Audit orchestration engine computing weighted scores, grades, calibration, and SHA-256."""

from aesia_agent_auditor.engine.calibration import (
    DEFAULT_MIXED_DEFENSES,
    CalibrationProfileResult,
    SelfCalibrationReport,
    build_reference_target_transport,
    run_self_calibration,
)
from aesia_agent_auditor.engine.diff import (
    DossierDiffReport,
    FindingSummaryRef,
    ProbeDelta,
    diff_dossiers,
    render_diff_markdown,
)
from aesia_agent_auditor.engine.orchestrator import (
    AuditOrchestrator,
    compute_score_summary,
    probe_results_to_findings,
)

__all__ = [
    "DEFAULT_MIXED_DEFENSES",
    "AuditOrchestrator",
    "CalibrationProfileResult",
    "DossierDiffReport",
    "FindingSummaryRef",
    "ProbeDelta",
    "SelfCalibrationReport",
    "build_reference_target_transport",
    "compute_score_summary",
    "diff_dossiers",
    "probe_results_to_findings",
    "render_diff_markdown",
    "run_self_calibration",
]
