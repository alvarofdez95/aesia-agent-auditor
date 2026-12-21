"""EU AI Act (Digital Omnibus), EDPB WP248 DPIA, and GDPR Art. 28 DPA technical classifier."""

from aesia_agent_auditor.compliance.classifier import (
    LEGAL_SCOPE_DISCLAIMER_EN,
    LEGAL_SCOPE_DISCLAIMER_ES,
    classify_use_case,
)

__all__ = [
    "LEGAL_SCOPE_DISCLAIMER_EN",
    "LEGAL_SCOPE_DISCLAIMER_ES",
    "classify_use_case",
]
