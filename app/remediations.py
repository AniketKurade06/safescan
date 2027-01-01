"""Fixed copy-paste remediation templates and optional AI explanation stub."""

from __future__ import annotations

from dataclasses import dataclass

from app.schemas import Finding, Remediation


@dataclass(frozen=True)
class RemediationTemplate:
    """Static remediation guidance for a known check_id."""

    impact: str
    fix_snippet: str
    owasp_ref: str


REMEDIATION_TEMPLATES: dict[str, RemediationTemplate] = {
    "headers.csp_missing": RemediationTemplate(
        impact="Without a Content-Security-Policy, browsers allow arbitrary scripts and frames, raising XSS risk.",
        fix_snippet=(
            'add_header Content-Security-Policy "default-src \'self\'; '
            'object-src \'none\'; frame-ancestors \'none\'; base-uri \'self\'" always;'
        ),
        owasp_ref="OWASP A05:2021 - Security Misconfiguration",
    ),
    "headers.csp_weak": RemediationTemplate(
        impact="Allowing 'unsafe-inline' or wildcard sources significantly weakens XSS protection.",
        fix_snippet=(
            'add_header Content-Security-Policy "default-src \'self\'; '
            'script-src \'self\'; object-src \'none\'; frame-ancestors \'self\'" always;'
        ),
        owasp_ref="OWASP A05:2021 - Security Misconfiguration",
    ),
    "headers.hsts_missing": RemediationTemplate(
        impact="Users can be downgraded to insecure HTTP on first visit or via SSL stripping.",
        fix_snippet=(
            'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;'
        ),
        owasp_ref="OWASP A05:2021 - Security Misconfiguration",
    ),
    "headers.no_framing_protection": RemediationTemplate(
        impact="Pages can be embedded in hostile iframes, enabling clickjacking attacks.",
        fix_snippet='add_header X-Frame-Options "DENY" always;',
        owasp_ref="OWASP A05:2021 - Security Misconfiguration",
    ),
    "headers.xcto_missing": RemediationTemplate(
        impact="Browsers may MIME-sniff responses into executable scripts or HTML.",
        fix_snippet='add_header X-Content-Type-Options "nosniff" always;',
        owasp_ref="OWASP A05:2021 - Security Misconfiguration",
    ),
    "headers.referrer_policy_missing": RemediationTemplate(
        impact="Full URLs including sensitive query parameters may leak to third-party origins.",
        fix_snippet='add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
        owasp_ref="OWASP A01:2021 - Broken Access Control",
    ),
    "headers.permissions_policy_missing": RemediationTemplate(
        impact="Browser features like camera, microphone, and geolocation are not explicitly restricted.",
        fix_snippet='add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;',
        owasp_ref="OWASP A05:2021 - Security Misconfiguration",
    ),
    "headers.version_leak": RemediationTemplate(
        impact="Exposed server or framework versions help attackers target known vulnerabilities.",
        fix_snippet="server_tokens off;\nproxy_hide_header X-Powered-By;",
        owasp_ref="OWASP A05:2021 - Security Misconfiguration",
    ),
    "tls.invalid_https": RemediationTemplate(
        impact="Traffic cannot be trusted as encrypted or authentic; users face interception warnings.",
        fix_snippet=(
            "# Install a valid certificate (e.g. Let's Encrypt) and enforce TLS:\n"
            "listen 443 ssl http2;\n"
            "ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;\n"
            "ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;"
        ),
        owasp_ref="OWASP A02:2021 - Cryptographic Failures",
    ),
    "tls.no_http_redirect": RemediationTemplate(
        impact="Users arriving over HTTP are not automatically upgraded to encrypted HTTPS.",
        fix_snippet="server {\n    listen 80;\n    return 301 https://$host$request_uri;\n}",
        owasp_ref="OWASP A02:2021 - Cryptographic Failures",
    ),
    "tls.legacy_tls": RemediationTemplate(
        impact="TLS 1.0 and 1.1 are deprecated and vulnerable to protocol downgrade attacks.",
        fix_snippet="ssl_protocols TLSv1.2 TLSv1.3;",
        owasp_ref="OWASP A02:2021 - Cryptographic Failures",
    ),
    "cookies.missing_secure": RemediationTemplate(
        impact="Cookies without Secure can be transmitted over plaintext HTTP.",
        fix_snippet="Set-Cookie: session=<value>; Secure; HttpOnly; SameSite=Lax; Path=/",
        owasp_ref="OWASP A02:2021 - Cryptographic Failures",
    ),
    "cookies.missing_httponly": RemediationTemplate(
        impact="Cookies without HttpOnly can be read by JavaScript during an XSS attack.",
        fix_snippet="Set-Cookie: session=<value>; Secure; HttpOnly; SameSite=Lax; Path=/",
        owasp_ref="OWASP A05:2021 - Security Misconfiguration",
    ),
    "cookies.missing_samesite": RemediationTemplate(
        impact="Cookies without SameSite are sent on cross-site requests, increasing CSRF risk.",
        fix_snippet="Set-Cookie: session=<value>; Secure; HttpOnly; SameSite=Lax; Path=/",
        owasp_ref="OWASP A01:2021 - Broken Access Control",
    ),
    "cors.arbitrary_origin_credentials": RemediationTemplate(
        impact="Reflecting arbitrary origins with credentials lets malicious sites read authenticated responses.",
        fix_snippet=(
            "# Allowlist explicit trusted origins instead of reflecting Origin:\n"
            'add_header Access-Control-Allow-Origin "https://app.example.com" always;\n'
            'add_header Access-Control-Allow-Credentials "true" always;'
        ),
        owasp_ref="OWASP A05:2021 - Security Misconfiguration",
    ),
    "exposure.directory_listing": RemediationTemplate(
        impact="Directory indexing reveals internal filenames, backups, and application layout.",
        fix_snippet="autoindex off;",
        owasp_ref="OWASP A05:2021 - Security Misconfiguration",
    ),
    "exposure.no_security_txt": RemediationTemplate(
        impact="Security researchers lack a standard contact path to report vulnerabilities responsibly.",
        fix_snippet=(
            "# Host at /.well-known/security.txt:\n"
            "Contact: mailto:security@example.com\n"
            "Expires: 2028-01-01T00:00:00.000Z"
        ),
        owasp_ref="OWASP A05:2021 - Security Misconfiguration",
    ),
    "exposure.exposed_env_or_git": RemediationTemplate(
        impact="Exposed .env or .git files leak source code, credentials, and environment secrets.",
        fix_snippet=(
            "location ~ /\\.(env|git) {\n"
            "    deny all;\n"
            "    return 404;\n"
            "}\n"
            "# Rotate all exposed credentials immediately."
        ),
        owasp_ref="OWASP A05:2021 - Security Misconfiguration",
    ),
    "frontend.secret_exposed": RemediationTemplate(
        impact="Hardcoded secrets in HTML or inline JS can be harvested by any visitor.",
        fix_snippet=(
            "# Remove secrets from client-side code, move calls to a server-side endpoint,\n"
            "# and rotate the exposed key immediately."
        ),
        owasp_ref="OWASP A02:2021 - Cryptographic Failures",
    ),
    "frontend.mixed_content": RemediationTemplate(
        impact="Loading HTTP resources on an HTTPS page allows tampering and eavesdropping.",
        fix_snippet=(
            '<!-- Replace http:// asset URLs with https://, or enforce upgrade: -->\n'
            '<meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests">'
        ),
        owasp_ref="OWASP A02:2021 - Cryptographic Failures",
    ),
    "frontend.stack_trace_or_comment": RemediationTemplate(
        impact="Stack traces and internal comments disclose paths, library versions, and logic details.",
        fix_snippet=(
            "# Disable debug mode in production and return generic error pages.\n"
            "# Strip internal developer comments during your build step."
        ),
        owasp_ref="OWASP A05:2021 - Security Misconfiguration",
    ),
}


def build_remediations(failed_findings: list[Finding]) -> list[Remediation]:
    """Generate deduplicated fixed-template remediations for failed findings."""
    items: list[Remediation] = []
    seen_check_ids: set[str] = set()

    for finding in failed_findings:
        if finding.status != "failed" or finding.check_id in seen_check_ids:
            continue
        seen_check_ids.add(finding.check_id)
        template = REMEDIATION_TEMPLATES.get(finding.check_id)
        if template is None:
            continue
        items.append(
            Remediation(
                issue=finding.title,
                impact=template.impact,
                fix_snippet=template.fix_snippet,
                owasp_ref=finding.owasp_ref or template.owasp_ref,
            )
        )
    return items


def explain_findings_stub(
    finding_names: list[str],
    *,
    enabled: bool = False,
) -> dict[str, str]:
    """Optional AI explanation stub (SPEC Rule 8).

    Accepts finding names only — never page content, headers, or secret values.
    """
    if not enabled:
        return {}
    return {
        name: f"AI explanation stub (disabled in v1.0) for finding: {name}"
        for name in finding_names
    }
