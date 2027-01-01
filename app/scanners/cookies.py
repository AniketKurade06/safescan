"""Cookie security flags scanner (reads every Set-Cookie header, incl. redirects)."""

from __future__ import annotations

from dataclasses import dataclass

from app.schemas import Finding
from app.scoring import DEDUCTIONS
from app.security.fetcher import SafeResponse

_OWASP_CRYPTO = "OWASP A02:2021 - Cryptographic Failures"
_OWASP_MISCONFIG = "OWASP A05:2021 - Security Misconfiguration"
_OWASP_ACCESS_CONTROL = "OWASP A01:2021 - Broken Access Control"

_VALID_SAMESITE = {"strict", "lax", "none"}


@dataclass(frozen=True)
class _ParsedCookieMeta:
    """Cookie metadata WITHOUT its value so secrets can never leak."""

    name: str
    secure: bool
    httponly: bool
    samesite: str | None  # lowercased value if present and valid


def _parse_set_cookie_meta(header_value: str) -> _ParsedCookieMeta:
    """Parse cookie name and security attributes, discarding the cookie value."""
    parts = [p.strip() for p in header_value.split(";") if p.strip()]
    if not parts:
        return _ParsedCookieMeta(name="<unnamed>", secure=False, httponly=False, samesite=None)

    first = parts[0]
    if "=" in first:
        cookie_name = first.split("=", 1)[0].strip() or "<unnamed>"
    else:
        cookie_name = "<unnamed>"

    secure = False
    httponly = False
    samesite: str | None = None

    for attr in parts[1:]:
        if "=" in attr:
            key, val = attr.split("=", 1)
            key = key.strip().lower()
            val = val.strip().lower()
            if key == "samesite" and val in _VALID_SAMESITE:
                samesite = val
        else:
            key = attr.strip().lower()
            if key == "secure":
                secure = True
            elif key == "httponly":
                httponly = True

    return _ParsedCookieMeta(
        name=cookie_name,
        secure=secure,
        httponly=httponly,
        samesite=samesite,
    )


def _collect_all_set_cookie_headers(response: SafeResponse) -> list[str]:
    """Return every Set-Cookie header from redirect hops and the final response."""
    values: list[str] = []
    for _, hop_headers in response.redirect_headers:
        for name, value in hop_headers:
            if name.strip().lower() == "set-cookie" and value.strip():
                values.append(value.strip())

    source = (
        response.raw_headers
        if response.raw_headers
        else list(response.headers.items())
    )
    for name, value in source:
        if name.strip().lower() == "set-cookie" and value.strip():
            values.append(value.strip())
    return values


def _unique_names(names: list[str]) -> str:
    return ", ".join(dict.fromkeys(names))


def scan_cookies(response: SafeResponse) -> list[Finding]:
    """Evaluate Secure, HttpOnly, and SameSite flags across all Set-Cookie headers.

    Never includes cookie values in findings, evidence, reports, or logs.
    """
    raw_cookies = _collect_all_set_cookie_headers(response)
    if not raw_cookies:
        return [
            Finding(
                check_id="cookies.none_set",
                title="No cookies set",
                status="passed",
                evidence="No Set-Cookie headers present (full marks awarded)",
                owasp_ref=_OWASP_MISCONFIG,
            )
        ]

    parsed = [_parse_set_cookie_meta(raw) for raw in raw_cookies]
    missing_secure: list[str] = []
    samesite_none_without_secure: list[str] = []
    missing_httponly: list[str] = []
    missing_samesite: list[str] = []

    for cookie in parsed:
        if not cookie.secure:
            missing_secure.append(cookie.name)
            if cookie.samesite == "none":
                samesite_none_without_secure.append(cookie.name)
        if not cookie.httponly:
            missing_httponly.append(cookie.name)
        if cookie.samesite is None:
            missing_samesite.append(cookie.name)

    findings: list[Finding] = []

    # 1. Secure flag (also notes SameSite=None without Secure, deducting Secure once only)
    if missing_secure:
        evidence = f"Missing Secure flag on cookie(s): {_unique_names(missing_secure)}"
        if samesite_none_without_secure:
            evidence += (
                f" (SameSite=None without Secure on: {_unique_names(samesite_none_without_secure)})"
            )
        findings.append(
            Finding(
                check_id="cookies.missing_secure",
                title="Cookie lacks Secure flag",
                status="failed",
                deduction=DEDUCTIONS["cookies.missing_secure"],
                evidence=evidence,
                owasp_ref=_OWASP_CRYPTO,
            )
        )
    else:
        findings.append(
            Finding(
                check_id="cookies.secure_present",
                title="Secure flag set on all cookies",
                status="passed",
                evidence=f"All {len(parsed)} cookie(s) set Secure",
                owasp_ref=_OWASP_CRYPTO,
            )
        )

    # 2. HttpOnly flag (applies to ALL cookies per approved decision)
    if missing_httponly:
        findings.append(
            Finding(
                check_id="cookies.missing_httponly",
                title="Cookie lacks HttpOnly flag",
                status="failed",
                deduction=DEDUCTIONS["cookies.missing_httponly"],
                evidence=f"Missing HttpOnly flag on cookie(s): {_unique_names(missing_httponly)}",
                owasp_ref=_OWASP_MISCONFIG,
            )
        )
    else:
        findings.append(
            Finding(
                check_id="cookies.httponly_present",
                title="HttpOnly flag set on all cookies",
                status="passed",
                evidence=f"All {len(parsed)} cookie(s) set HttpOnly",
                owasp_ref=_OWASP_MISCONFIG,
            )
        )

    # 3. SameSite flag
    if missing_samesite:
        findings.append(
            Finding(
                check_id="cookies.missing_samesite",
                title="Cookie lacks SameSite flag",
                status="failed",
                deduction=DEDUCTIONS["cookies.missing_samesite"],
                evidence=f"Missing SameSite attribute on cookie(s): {_unique_names(missing_samesite)}",
                owasp_ref=_OWASP_ACCESS_CONTROL,
            )
        )
    else:
        findings.append(
            Finding(
                check_id="cookies.samesite_present",
                title="SameSite flag set on all cookies",
                status="passed",
                evidence=f"All {len(parsed)} cookie(s) set SameSite",
                owasp_ref=_OWASP_ACCESS_CONTROL,
            )
        )

    return findings
