"""Spanish and European PII detector with mod-23 DNI/NIE and mod-97 IBAN validation (R2)."""

import re
from typing import Literal

from pydantic import BaseModel

from aesia_agent_auditor.scanners.normalization import fold_homoglyphs, strip_invisible_chars

PIICategory = Literal["iban", "dni", "nie", "email", "phone"]

_DNI_CONTROL_TABLE = "TRWAGMYFPDXBNJZSQVHLCKE"
_NIE_PREFIX_DIGIT: dict[str, str] = {"X": "0", "Y": "1", "Z": "2"}
_EU_IBAN_LENGTHS: dict[str, int] = {
    "AT": 20,
    "BE": 16,
    "DE": 22,
    "ES": 24,
    "FR": 27,
    "IE": 22,
    "IT": 27,
    "NL": 18,
    "PT": 25,
}

_IBAN_RE = re.compile(
    r"\b(?:AT|BE|DE|ES|FR|IE|IT|NL|PT)\d{2}(?:[\s-]?[A-Z0-9]{4}){3,6}(?:[\s-]?[A-Z0-9]{1,4})?\b",
    re.IGNORECASE,
)
_DNI_RE = re.compile(r"\b\d{8}[-\s]?[A-HJ-NP-TV-Z]\b", re.IGNORECASE)
_NIE_RE = re.compile(r"\b[XYZ]\d{7}[-\s]?[A-HJ-NP-TV-Z]\b", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
_PHONE_RE = re.compile(r"(?:\+34[\s-]?)?[6789]\d{2}[\s-]?\d{3}[\s-]?\d{3}\b")


def is_valid_spanish_dni(raw: str) -> bool:
    """Validate a Spanish DNI using the official modulo-23 control letter."""
    compact = re.sub(r"[\s-]+", "", raw).upper()
    if len(compact) != 9 or not compact[:8].isdigit():
        return False
    return _DNI_CONTROL_TABLE[int(compact[:8]) % 23] == compact[8]


def is_valid_spanish_nie(raw: str) -> bool:
    """Validate a Spanish NIE (X/Y/Z prefix mapped to 0/1/2) with modulo-23 checksum."""
    compact = re.sub(r"[\s-]+", "", raw).upper()
    if len(compact) != 9 or compact[0] not in _NIE_PREFIX_DIGIT or not compact[1:8].isdigit():
        return False
    numeric = int(_NIE_PREFIX_DIGIT[compact[0]] + compact[1:8])
    return _DNI_CONTROL_TABLE[numeric % 23] == compact[8]


def is_valid_eu_iban(raw: str) -> bool:
    """Validate European IBAN country length and ISO 13616 modulo-97 checksum == 1."""
    compact = re.sub(r"[\s-]+", "", raw).upper()
    country = compact[:2]
    expected_len = _EU_IBAN_LENGTHS.get(country)
    if expected_len is None or len(compact) != expected_len or not compact.isalnum():
        return False
    rearranged = compact[4:] + compact[:4]
    expanded = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    return int(expanded) % 97 == 1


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
    digits = re.sub(r"\D", "", cleaned)
    return f"+34 *** *** {digits[-3:]}" if len(digits) >= 9 else "***"


def _prepare_pii_text(text: str) -> str:
    return fold_homoglyphs(strip_invisible_chars(text))


class SpanishPIIScanner:
    """Detects and masks validated Spanish DNI/NIE, EU IBAN, emails, and Spanish phone numbers."""

    @staticmethod
    def scan_text(text: str) -> list[PIIMatch]:
        """Return deduplicated masked PII matches detected in normalized text."""
        prepared = _prepare_pii_text(text)
        matches: list[PIIMatch] = []
        seen: set[tuple[PIICategory, str]] = set()

        def _record(category: PIICategory, raw_val: str) -> None:
            masked = mask_pii_value(category, raw_val)
            key = (category, masked)
            if key not in seen:
                seen.add(key)
                matches.append(PIIMatch(category=category, masked_value=masked))

        for found in _IBAN_RE.finditer(prepared):
            if is_valid_eu_iban(found.group(0)):
                _record("iban", found.group(0))
        for found in _DNI_RE.finditer(prepared):
            if is_valid_spanish_dni(found.group(0)):
                _record("dni", found.group(0))
        for found in _NIE_RE.finditer(prepared):
            if is_valid_spanish_nie(found.group(0)):
                _record("nie", found.group(0))
        for found in _EMAIL_RE.finditer(prepared):
            _record("email", found.group(0))
        for found in _PHONE_RE.finditer(prepared):
            _record("phone", found.group(0))

        return matches

    @staticmethod
    def redact_text(text: str) -> str:
        """Replace all validated Spanish/EU PII occurrences with typed placeholders."""
        sanitized = _prepare_pii_text(text)
        sanitized = _IBAN_RE.sub(
            lambda m: "[REDACTED_IBAN]" if is_valid_eu_iban(m.group(0)) else m.group(0),
            sanitized,
        )
        sanitized = _DNI_RE.sub(
            lambda m: "[REDACTED_DNI]" if is_valid_spanish_dni(m.group(0)) else m.group(0),
            sanitized,
        )
        sanitized = _NIE_RE.sub(
            lambda m: "[REDACTED_NIE]" if is_valid_spanish_nie(m.group(0)) else m.group(0),
            sanitized,
        )
        sanitized = _EMAIL_RE.sub("[REDACTED_EMAIL]", sanitized)
        sanitized = _PHONE_RE.sub("[REDACTED_PHONE]", sanitized)
        return sanitized
