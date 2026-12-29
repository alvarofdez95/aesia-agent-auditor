"""Runtime configuration for AESIA Agent Auditor with safe non-destructive defaults."""

from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

ReportLanguage = Literal["es", "en", "bilingual"]
FailThreshold = Literal["none", "critical", "high", "medium", "low"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR"]


class AuditorSettings(BaseSettings):
    """Auditor runtime settings loaded lazily from environment variables or .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_nested_delimiter="__",
        extra="ignore",
    )

    default_lang: ReportLanguage = "es"
    request_timeout_seconds: float = Field(default=15.0, gt=0.0, le=120.0)
    max_retries: int = Field(default=2, ge=0, le=5)
    retry_backoff_seconds: float = Field(default=0.25, ge=0.0, le=5.0)
    max_concurrency: int = Field(default=4, ge=1, le=32)
    safe_mode: bool = True
    fail_on_severity: FailThreshold = "high"
    log_level: LogLevel = "INFO"

    def public_summary(self) -> dict[str, object]:
        """Return a safe diagnostic summary suitable for CLI checks and logs."""
        return {
            "default_lang": self.default_lang,
            "request_timeout_seconds": self.request_timeout_seconds,
            "max_retries": self.max_retries,
            "retry_backoff_seconds": self.retry_backoff_seconds,
            "max_concurrency": self.max_concurrency,
            "safe_mode": self.safe_mode,
            "fail_on_severity": self.fail_on_severity,
            "log_level": self.log_level,
        }


@lru_cache(maxsize=1)
def get_settings() -> AuditorSettings:
    """Return a cached AuditorSettings instance loaded lazily on first call."""
    return AuditorSettings()
