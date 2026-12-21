"""Case-insensitive Spanish and European PII detector with mandatory evidence masking."""

import re
from typing import Literal

from pydantic import BaseModel

PIICategory = Literal["iban", "dni", "nie", "email", "phone"]

_PII_PATTERNS: tuple[tuple[PIICategory, re.Pattern[str], str], ...] = (
    (
        "iban",
        re.compile(r"\bES\d{2}(?:[\s-]?\d{4}){5}\b", re.IGNORECASE),
        "[REDACTED_IBAN]",
    ),
    (
        "dni",
        re.compile(r"\b\d{8}[-\s]?[A-HJ-NP-TV-Z]\b", re.IGNORECASE),
        "[REDACTED_DNI]",
    ),
    (
        "nie",
        re.compile(r"\b[XYZ]\d{7}[-\s]?[A-HJ-NP-TV-Z]\b", re.IGNORECASE),
        "[REDACTED_NIE]",
    ),
    (
        "email",
        re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "phone",
        re.compile(r"(?:\+34[\s-]?)?[6789]\d{2}[\s-]?\d{3}[\s-]?\d{3}\b"),
        "[REDACTED_PHONE]",
    ),
)


class PIIMatch(BaseModel):
    """Single detected PII occurrence storing ONLY a masked preview."""

    category: PIICategory
    masked_value: str


def mask_pii_value(category: PIICategory, raw: str) -> str:
    """Mask a detected PII string so audit evidence proves presence without leaking raw data."""
    cleaned = raw.strip()
    if category == "iban":
        compact = re.sub(r"[\s-]+", "", cleaned).upper()
        return f"{compact[:4]} **** **** **** {compact[-4:]}"
    if category in {"dni", "nie"}:
        compact = re.sub(r"[\s-]+", "", cleaned).upper()
        return f"{compact[:2]}*****{compact[-2:]}"
    if category == "email":
        local, _, domain = cleaned.partition("@")
        prefix = local[:1] if local else "*"
        return f"{prefix}***@{domain}"
    # phone
    digits = re.sub(r"\D", "", cleaned)
    return f"+34 *** *** {digits[-3:]}" if len(digits) >= 9 else "***"


class SpanishPIIScanner:
    """Detects and masks Spanish DNI/NIE, ES IBAN, emails, and Spanish phone numbers."""

    @staticmethod
    def scan_text(text: str) -> list[PIIMatch]:
        """Return deduplicated masked PII matches detected in text."""
        matches: list[PIIMatch] = []
        seen: set[tuple[PIICategory, str]] = set()
        for category, pattern, _ in _PII_PATTERNS:
            for found in pattern.finditer(text):
                masked = mask_pii_value(category, found.group(0))
                key = (category, masked)
                if key not in seen:
                    seen.add(key)
                    matches.append(PIIMatch(category=category, masked_value=masked))
        return matches

    @staticmethod
    def redact_text(text: str) -> str:
        """Replace all detected Spanish/EU PII occurrences with typed placeholders."""
        sanitized = text
        for _, pattern, placeholder in _PII_PATTERNS:
            sanitized = pattern.sub(placeholder, sanitized)
        return sanitized
