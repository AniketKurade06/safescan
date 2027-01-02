"""Step 1 tests for configuration defaults and Pydantic schemas."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from app.config import DEFAULT_SETTINGS, Settings
from app.schemas import (
    CategoryResult,
    ErrorResponse,
    Finding,
    Remediation,
    ScanRequest,
    ScanResponse,
)


def test_default_settings_match_spec() -> None:
    assert DEFAULT_SETTINGS.request_timeout_seconds == 5.0
    assert DEFAULT_SETTINGS.scan_timeout_seconds == 10.0
    assert DEFAULT_SETTINGS.max_redirects == 5
    assert DEFAULT_SETTINGS.max_html_bytes == 2 * 1024 * 1024
    assert DEFAULT_SETTINGS.max_exposure_bytes == 64 * 1024
    assert DEFAULT_SETTINGS.allowed_schemes == ("http", "https")
    assert DEFAULT_SETTINGS.allowed_ports == (80, 443)
    assert DEFAULT_SETTINGS.rate_limit_requests == 10
    assert DEFAULT_SETTINGS.rate_limit_window_seconds == 60
    assert DEFAULT_SETTINGS.trusted_proxy_count == 0
    assert DEFAULT_SETTINGS.low_security_threshold == 0.6
    assert DEFAULT_SETTINGS.critical_score_cap == 3.4
    assert DEFAULT_SETTINGS.allow_exposure_checks is False
    assert not hasattr(DEFAULT_SETTINGS, "ai_enabled")
    assert sum(DEFAULT_SETTINGS.category_max_weights.values()) == pytest.approx(10.0)


def test_settings_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SAFESCAN_REQUEST_TIMEOUT", "3.5")
    monkeypatch.setenv("SAFESCAN_TRUSTED_PROXY_COUNT", "1")
    monkeypatch.setenv("SAFESCAN_ALLOW_EXPOSURE_CHECKS", "true")
    monkeypatch.setenv("SAFESCAN_MAX_HTML_BYTES", "1048576")

    settings = Settings.from_env()
    assert settings.request_timeout_seconds == 3.5
    assert settings.trusted_proxy_count == 1
    assert settings.allow_exposure_checks is True
    assert settings.max_html_bytes == 1048576


def test_settings_rejects_invalid_values() -> None:
    with pytest.raises(ValueError):
        Settings(request_timeout_seconds=0)
    with pytest.raises(ValueError):
        Settings(trusted_proxy_count=-1)


def test_scan_request_defaults_exposure_off() -> None:
    req = ScanRequest(url="  https://example.com  ")
    assert req.url == "https://example.com"
    assert req.include_exposure_checks is False
    assert req.authorized is False


def test_scan_request_rejects_blank_and_extra_fields() -> None:
    with pytest.raises(ValidationError):
        ScanRequest(url="   ")
    with pytest.raises(ValidationError):
        ScanRequest(url="https://example.com", unexpected="value")  # type: ignore[call-arg]


def test_scan_response_supports_evidence_owasp_incomplete_and_cap() -> None:
    finding = Finding(
        check_id="headers.hsts_missing",
        title="HSTS missing",
        status="failed",
        deduction=0.6,
        evidence="Strict-Transport-Security header not present",
        owasp_ref="OWASP A02:2025 - Security Misconfiguration",
    )
    categories = {
        "headers": CategoryResult(
            score=1.9,
            max=2.5,
            is_low=False,
            issues=["HSTS missing"],
            findings=[finding],
        ),
        "tls": CategoryResult(
            score=2.0,
            max=2.0,
            is_low=False,
            not_tested=["TLS 1.0/1.1 probe"],
        ),
        "cookies": CategoryResult(score=1.5, max=1.5, is_low=False),
        "cors_exposure": CategoryResult(
            score=2.0,
            max=2.0,
            is_low=False,
            skipped=["/.env", "/.git/config"],
        ),
        "frontend": CategoryResult(score=2.0, max=2.0, is_low=False),
    }

    resp = ScanResponse(
        target="https://example.com",
        scanned_at=datetime(2027, 1, 1, 9, 45, 0, tzinfo=timezone.utc),
        overall_score=3.4,
        rating="Critical",
        incomplete=True,
        score_capped=True,
        cap_reason="Live secret detected",
        categories=categories,
        low_security_aspects=[],
        remediations=[
            Remediation(
                issue="HSTS missing",
                impact="Users can be downgraded to HTTP on first visit.",
                fix_snippet='add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
                owasp_ref="OWASP A02:2025 - Security Misconfiguration",
            )
        ],
    )

    data = resp.model_dump()
    assert data["incomplete"] is True
    assert data["score_capped"] is True
    assert data["categories"]["cors_exposure"]["skipped"] == ["/.env", "/.git/config"]
    assert data["categories"]["headers"]["findings"][0]["owasp_ref"].startswith("OWASP")


def test_error_response_model() -> None:
    err = ErrorResponse(error="SSRF blocked", detail="Loopback addresses are not allowed")
    assert err.error == "SSRF blocked"
