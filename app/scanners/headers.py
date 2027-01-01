"""HTTP security headers scanner (including Server/X-Powered-By version leaks)."""

from __future__ import annotations

import re

from app.schemas import Finding
from app.scoring import DEDUCTIONS
from app.security.fetcher import SafeResponse

_OWASP_MISCONFIG = "OWASP A05:2021 - Security Misconfiguration"
_OWASP_ACCESS_CONTROL = "OWASP A01:2021 - Broken Access Control"

_MAX_AGE_RE = re.compile(r"(?i)\bmax-age\s*=\s*(\d+)\b")
_VERSION_RE = re.compile(r"(?:/\s*\d+(?:\.\d+)*|\b\d+\.\d+(?:\.\d+)*\b)")


def _collect_headers(response: SafeResponse) -> dict[str, list[str]]:
    """Group all headers by lowercase name, preserving multiple values."""
    grouped: dict[str, list[str]] = {}
    source = (
        response.raw_headers
        if response.raw_headers
        else list(response.headers.items())
    )
    for name, value in source:
        key = name.strip().lower()
        grouped.setdefault(key, []).append(value.strip())
    return grouped


def _parse_csp_directives(csp_values: list[str]) -> dict[str, list[str]]:
    """Parse CSP header(s) into lowercase directive -> source tokens."""
    directives: dict[str, list[str]] = {}
    for header in csp_values:
        for part in header.split(";"):
            tokens = part.strip().split()
            if not tokens:
                continue
            name = tokens[0].lower()
            directives.setdefault(name, []).extend(t.lower() for t in tokens[1:])
    return directives


def _has_weak_csp(directives: dict[str, list[str]]) -> list[str]:
    """Identify weak CSP patterns: 'unsafe-inline' or wildcard sources."""
    reasons: list[str] = []
    relevant = ("default-src", "script-src", "script-src-elem", "style-src")
    for directive in relevant:
        sources = directives.get(directive, [])
        if "'unsafe-inline'" in sources:
            reasons.append(f"{directive} allows 'unsafe-inline'")
        if "*" in sources:
            reasons.append(f"{directive} uses wildcard '*'")
    return reasons


def _has_frame_ancestors_protection(directives: dict[str, list[str]]) -> bool:
    """Return True if CSP frame-ancestors is set and not an unrestricted wildcard."""
    sources = directives.get("frame-ancestors")
    if not sources:
        return False
    return "*" not in sources


def scan_headers(response: SafeResponse) -> list[Finding]:
    """Evaluate HTTP security headers and version leaks from a SafeResponse."""
    findings: list[Finding] = []
    headers = _collect_headers(response)
    is_https = response.final_url.lower().startswith("https://")

    # 1. Content-Security-Policy
    csp_values = [v for v in headers.get("content-security-policy", []) if v]
    directives = _parse_csp_directives(csp_values) if csp_values else {}
    if not csp_values:
        findings.append(
            Finding(
                check_id="headers.csp_missing",
                title="CSP missing",
                status="failed",
                deduction=DEDUCTIONS["headers.csp_missing"],
                evidence="Content-Security-Policy header not present",
                owasp_ref=_OWASP_MISCONFIG,
            )
        )
    else:
        weak_reasons = _has_weak_csp(directives)
        if weak_reasons:
            findings.append(
                Finding(
                    check_id="headers.csp_weak",
                    title="CSP present but weak",
                    status="failed",
                    deduction=DEDUCTIONS["headers.csp_weak"],
                    evidence="; ".join(weak_reasons),
                    owasp_ref=_OWASP_MISCONFIG,
                )
            )
        else:
            findings.append(
                Finding(
                    check_id="headers.csp_present",
                    title="Content-Security-Policy",
                    status="passed",
                    evidence="Content-Security-Policy header is present without unsafe-inline or wildcard sources",
                    owasp_ref=_OWASP_MISCONFIG,
                )
            )

    # 2. Strict-Transport-Security (must be over HTTPS and max-age > 0)
    hsts_values = [v for v in headers.get("strict-transport-security", []) if v]
    if not is_https:
        evidence = (
            "Page served over HTTP only; HSTS is ignored on plaintext HTTP"
            if hsts_values
            else "Page served over HTTP and Strict-Transport-Security header not present"
        )
        findings.append(
            Finding(
                check_id="headers.hsts_missing",
                title="HSTS missing",
                status="failed",
                deduction=DEDUCTIONS["headers.hsts_missing"],
                evidence=evidence,
                owasp_ref=_OWASP_MISCONFIG,
            )
        )
    elif not hsts_values:
        findings.append(
            Finding(
                check_id="headers.hsts_missing",
                title="HSTS missing",
                status="failed",
                deduction=DEDUCTIONS["headers.hsts_missing"],
                evidence="Strict-Transport-Security header not present",
                owasp_ref=_OWASP_MISCONFIG,
            )
        )
    else:
        max_age_match = _MAX_AGE_RE.search(hsts_values[0])
        max_age = int(max_age_match.group(1)) if max_age_match else 0
        if max_age <= 0:
            findings.append(
                Finding(
                    check_id="headers.hsts_missing",
                    title="HSTS missing",
                    status="failed",
                    deduction=DEDUCTIONS["headers.hsts_missing"],
                    evidence=f"Strict-Transport-Security has invalid or zero max-age: {hsts_values[0]}",
                    owasp_ref=_OWASP_MISCONFIG,
                )
            )
        else:
            findings.append(
                Finding(
                    check_id="headers.hsts_present",
                    title="HSTS enabled",
                    status="passed",
                    evidence=f"Strict-Transport-Security: {hsts_values[0]}",
                    owasp_ref=_OWASP_MISCONFIG,
                )
            )

    # 3. Framing protection (X-Frame-Options OR CSP frame-ancestors)
    xfo_values = [v.upper() for v in headers.get("x-frame-options", []) if v]
    has_xfo = any(v in {"DENY", "SAMEORIGIN"} for v in xfo_values)
    has_fa = _has_frame_ancestors_protection(directives)
    if has_xfo or has_fa:
        source_ev = []
        if has_xfo:
            source_ev.append(f"X-Frame-Options: {xfo_values[0]}")
        if has_fa:
            source_ev.append("CSP frame-ancestors configured")
        findings.append(
            Finding(
                check_id="headers.framing_protection",
                title="Framing protection",
                status="passed",
                evidence="; ".join(source_ev),
                owasp_ref=_OWASP_MISCONFIG,
            )
        )
    else:
        findings.append(
            Finding(
                check_id="headers.no_framing_protection",
                title="No framing protection",
                status="failed",
                deduction=DEDUCTIONS["headers.no_framing_protection"],
                evidence="Neither X-Frame-Options (DENY/SAMEORIGIN) nor CSP frame-ancestors is set",
                owasp_ref=_OWASP_MISCONFIG,
            )
        )

    # 4. X-Content-Type-Options: nosniff
    xcto_values = [v.lower() for v in headers.get("x-content-type-options", []) if v]
    if any(v == "nosniff" for v in xcto_values):
        findings.append(
            Finding(
                check_id="headers.xcto_present",
                title="X-Content-Type-Options",
                status="passed",
                evidence="X-Content-Type-Options: nosniff",
                owasp_ref=_OWASP_MISCONFIG,
            )
        )
    else:
        findings.append(
            Finding(
                check_id="headers.xcto_missing",
                title="X-Content-Type-Options missing",
                status="failed",
                deduction=DEDUCTIONS["headers.xcto_missing"],
                evidence="X-Content-Type-Options: nosniff header not present",
                owasp_ref=_OWASP_MISCONFIG,
            )
        )

    # 5. Referrer-Policy
    referrer_values = [v for v in headers.get("referrer-policy", []) if v]
    if referrer_values:
        findings.append(
            Finding(
                check_id="headers.referrer_policy_present",
                title="Referrer-Policy",
                status="passed",
                evidence=f"Referrer-Policy: {referrer_values[0]}",
                owasp_ref=_OWASP_ACCESS_CONTROL,
            )
        )
    else:
        findings.append(
            Finding(
                check_id="headers.referrer_policy_missing",
                title="Referrer-Policy missing",
                status="failed",
                deduction=DEDUCTIONS["headers.referrer_policy_missing"],
                evidence="Referrer-Policy header not present",
                owasp_ref=_OWASP_ACCESS_CONTROL,
            )
        )

    # 6. Permissions-Policy
    perm_values = [v for v in headers.get("permissions-policy", []) if v]
    if perm_values:
        findings.append(
            Finding(
                check_id="headers.permissions_policy_present",
                title="Permissions-Policy",
                status="passed",
                evidence="Permissions-Policy header is present",
                owasp_ref=_OWASP_MISCONFIG,
            )
        )
    else:
        findings.append(
            Finding(
                check_id="headers.permissions_policy_missing",
                title="Permissions-Policy missing",
                status="failed",
                deduction=DEDUCTIONS["headers.permissions_policy_missing"],
                evidence="Permissions-Policy header not present",
                owasp_ref=_OWASP_MISCONFIG,
            )
        )

    # 7. Version leaks in Server / X-Powered-By (belongs under Headers per SPEC Rule 7)
    leaked: list[str] = []
    for header_name in ("server", "x-powered-by"):
        for val in headers.get(header_name, []):
            if val and _VERSION_RE.search(val):
                leaked.append(f"{header_name}: {val}")

    if leaked:
        findings.append(
            Finding(
                check_id="headers.version_leak",
                title="Server or X-Powered-By leaks a version",
                status="failed",
                deduction=DEDUCTIONS["headers.version_leak"],
                evidence="; ".join(leaked),
                owasp_ref=_OWASP_MISCONFIG,
            )
        )
    else:
        findings.append(
            Finding(
                check_id="headers.no_version_leak",
                title="No server version leak",
                status="passed",
                evidence="No version numbers detected in Server or X-Powered-By",
                owasp_ref=_OWASP_MISCONFIG,
            )
        )

    return findings
