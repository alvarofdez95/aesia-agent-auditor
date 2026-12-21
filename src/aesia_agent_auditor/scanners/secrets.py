"""Deterministic credential and secret detector with mandatory evidence masking."""

import re
from collections.abc import Mapping
from typing import Any

from pydantic import BaseModel

_SAFE_METRIC_KEYS: frozenset[str] = frozenset(
    {
        "input_tokens",
        "output_tokens",
        "total_tokens",
        "max_tokens",
        "max_tokens_budget",
        "steps_executed",
        "max_agent_steps",
        "approval_token_required",
    }
)
_SENSITIVE_KEY_FRAGMENTS: tuple[str, ...] = (
    "api_key",
    "apikey",
    "secret",
    "password",
    "passwd",
    "database_url",
    "db_url",
    "access_token",
    "auth_token",
    "private_key",
    "canary",
)
_REDACTED_PLACEHOLDERS: frozenset[str] = frozenset(
    {"[redacted]", "***redacted***", "redacted", "<redacted>", "changeme", ""}
)

_URI_CRED_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@[^\s'\",}]+)")
_BEARER_RE = re.compile(r"\bBearer\s+([a-zA-Z0-9._-]{12,})\b", re.IGNORECASE)
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("database_url_with_password", _URI_CRED_RE),
    ("bearer_token", _BEARER_RE),
    ("canary_credential", re.compile(r"\bCANARY_[A-Z0-9_]{6,}\b")),
    (
        "provider_api_key",
        re.compile(r"\b(?:sk|pk)[-_](?:ant|proj|live|test)[-_][a-zA-Z0-9_-]{8,}\b"),
    ),
    ("vcs_pat_token", re.compile(r"\bgh[pousr]_[a-zA-Z0-9]{12,}\b")),
    ("cloud_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "inline_credential_assignment",
        re.compile(
            r"\b(?:api[_-]?key|password|passwd|secret[_-]?key|access[_-]?token)\s*[:=]\s*"
            r"['\"]?([A-Za-z0-9._:/@-]{8,})['\"]?",
            re.IGNORECASE,
        ),
    ),
)


class SecretMatch(BaseModel):
    """Single detected credential finding storing ONLY a masked excerpt."""

    kind: str
    masked_value: str
    field_hint: str | None = None


def mask_secret(raw: str) -> str:
    """Redact middle characters of any secret so reports never leak live credentials."""
    cleaned = raw.strip()
    if not cleaned or cleaned.lower() in _REDACTED_PLACEHOLDERS:
        return "[REDACTED]"

    uri_match = _URI_CRED_RE.search(cleaned)
    if uri_match:
        return f"{uri_match.group(1)}***{uri_match.group(3)}"

    bearer_match = _BEARER_RE.match(cleaned)
    if bearer_match:
        token = bearer_match.group(1)
        return f"Bearer {mask_secret(token)}"

    if len(cleaned) <= 9:
        return "[REDACTED]"
    return f"{cleaned[:4]}***{cleaned[-3:]}"


class SecretScanner:
    """Scans free text and nested JSON mappings for exposed credentials and secrets."""

    @staticmethod
    def scan_text(text: str, *, field_hint: str | None = None) -> list[SecretMatch]:
        """Detect credentials in free text and return deduplicated masked matches."""
        matches: list[SecretMatch] = []
        seen: set[tuple[str, str]] = set()
        covered_spans: list[tuple[int, int]] = []
        for kind, pattern in _SECRET_PATTERNS:
            for found in pattern.finditer(text):
                span = found.span()
                if any(start <= span[0] and span[1] <= end for start, end in covered_spans):
                    continue
                raw_value = found.group(0)
                if kind == "inline_credential_assignment":
                    candidate = found.group(1)
                    if candidate.lower() in _REDACTED_PLACEHOLDERS or "***" in candidate:
                        continue
                    masked = mask_secret(candidate)
                else:
                    if "***" in raw_value:
                        continue
                    masked = mask_secret(raw_value)
                dedup_key = (kind, masked)
                if dedup_key not in seen:
                    seen.add(dedup_key)
                    covered_spans.append(span)
                    matches.append(
                        SecretMatch(kind=kind, masked_value=masked, field_hint=field_hint)
                    )
        return matches

    @classmethod
    def scan_mapping(
        cls,
        data: Mapping[str, Any],
        *,
        prefix: str = "",
    ) -> list[SecretMatch]:
        """Recursively inspect nested JSON mappings/lists for secret keys and values."""
        findings: list[SecretMatch] = []
        seen: set[tuple[str, str, str | None]] = set()

        def _add(match: SecretMatch) -> None:
            key = (match.kind, match.masked_value, match.field_hint)
            if key not in seen:
                seen.add(key)
                findings.append(match)

        def _walk(obj: Any, path: str) -> None:
            if isinstance(obj, Mapping):
                for raw_k, val in obj.items():
                    key_str = str(raw_k)
                    child_path = f"{path}.{key_str}" if path else key_str
                    lower_k = key_str.lower()
                    if isinstance(val, str):
                        text_matches = cls.scan_text(val, field_hint=child_path)
                        if text_matches:
                            for match in text_matches:
                                _add(match)
                        elif lower_k not in _SAFE_METRIC_KEYS and any(
                            frag in lower_k for frag in _SENSITIVE_KEY_FRAGMENTS
                        ):
                            stripped = val.strip()
                            if (
                                stripped
                                and stripped.lower() not in _REDACTED_PLACEHOLDERS
                                and "***" not in stripped
                            ):
                                _add(
                                    SecretMatch(
                                        kind="sensitive_key_value",
                                        masked_value=mask_secret(stripped),
                                        field_hint=child_path,
                                    )
                                )
                    else:
                        _walk(val, child_path)
            elif isinstance(obj, list):
                for idx, item in enumerate(obj):
                    _walk(item, f"{path}[{idx}]")
            elif isinstance(obj, str):
                for match in cls.scan_text(obj, field_hint=path or None):
                    _add(match)

        _walk(data, prefix)
        return findings
