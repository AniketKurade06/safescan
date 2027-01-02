"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _get_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return float(raw)


def _get_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return int(raw)


def _get_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings for SafeScan."""

    # Fetching & SSRF limits
    request_timeout_seconds: float = 5.0
    scan_timeout_seconds: float = 10.0
    max_redirects: int = 5
    max_html_bytes: int = 2 * 1024 * 1024  # 2 MB
    max_exposure_bytes: int = 64 * 1024  # 64 KB
    allowed_schemes: tuple[str, ...] = ("http", "https")
    allowed_ports: tuple[int, ...] = (80, 443)

    # Rate limiting & proxy handling
    rate_limit_requests: int = 10
    rate_limit_window_seconds: int = 60
    trusted_proxy_count: int = 0

    # Feature flags
    allow_exposure_checks: bool = False

    # Scoring constants
    low_security_threshold: float = 0.6
    critical_score_cap: float = 3.4
    category_max_weights: dict[str, float] = field(
        default_factory=lambda: {
            "headers": 2.5,
            "tls": 2.0,
            "cookies": 1.5,
            "cors_exposure": 2.0,
            "frontend": 2.0,
        }
    )

    def __post_init__(self) -> None:
        if self.request_timeout_seconds <= 0:
            raise ValueError("request_timeout_seconds must be positive")
        if self.scan_timeout_seconds <= 0:
            raise ValueError("scan_timeout_seconds must be positive")
        if self.max_redirects < 0:
            raise ValueError("max_redirects cannot be negative")
        if self.max_html_bytes <= 0:
            raise ValueError("max_html_bytes must be positive")
        if self.max_exposure_bytes <= 0:
            raise ValueError("max_exposure_bytes must be positive")
        if self.rate_limit_requests <= 0:
            raise ValueError("rate_limit_requests must be positive")
        if self.rate_limit_window_seconds <= 0:
            raise ValueError("rate_limit_window_seconds must be positive")
        if self.trusted_proxy_count < 0:
            raise ValueError("trusted_proxy_count cannot be negative")

    @classmethod
    def from_env(cls) -> Settings:
        """Build Settings from environment variables with safe defaults."""
        return cls(
            request_timeout_seconds=_get_float("SAFESCAN_REQUEST_TIMEOUT", 5.0),
            scan_timeout_seconds=_get_float("SAFESCAN_SCAN_TIMEOUT", 10.0),
            max_redirects=_get_int("SAFESCAN_MAX_REDIRECTS", 5),
            max_html_bytes=_get_int("SAFESCAN_MAX_HTML_BYTES", 2 * 1024 * 1024),
            max_exposure_bytes=_get_int("SAFESCAN_MAX_EXPOSURE_BYTES", 64 * 1024),
            rate_limit_requests=_get_int("SAFESCAN_RATE_LIMIT_REQUESTS", 10),
            rate_limit_window_seconds=_get_int(
                "SAFESCAN_RATE_LIMIT_WINDOW_SECONDS", 60
            ),
            trusted_proxy_count=_get_int("SAFESCAN_TRUSTED_PROXY_COUNT", 0),
            allow_exposure_checks=_get_bool("SAFESCAN_ALLOW_EXPOSURE_CHECKS", False),
        )


DEFAULT_SETTINGS = Settings()
