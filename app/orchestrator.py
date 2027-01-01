"""Scan orchestrator: fetches main page once and runs scanners concurrently."""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

from app.config import DEFAULT_SETTINGS, Settings
from app.remediations import build_remediations
from app.scanners.cookies import scan_cookies
from app.scanners.cors_exposure import scan_cors_exposure
from app.scanners.frontend import scan_frontend
from app.scanners.headers import scan_headers
from app.scanners.tls import CertProbeFn, LegacyProbeFn, scan_tls
from app.schemas import CategoryName, CategoryResult, Finding, ScanResponse
from app.scoring import CATEGORY_ORDER, DEDUCTIONS, build_scan_response
from app.security.fetcher import CertificateValidationError, SafeFetcher
from app.security.masking import sanitize_url
from app.security.ssrf import (
    DnsResolver,
    ValidatedTarget,
    default_dns_resolver,
    validate_url_and_resolve,
)

logger = logging.getLogger("safescan.orchestrator")

_OWASP_MISCONFIG = "OWASP A02:2025 - Security Misconfiguration"


class AuthorizationRequiredError(ValueError):
    """Raised when exposure checks are requested without explicit authorization."""


def _make_unavailable_finding(category: CategoryName, reason: str) -> list[Finding]:
    return [
        Finding(
            check_id=f"{category}.unavailable",
            title=f"{category} scan unavailable",
            status="not_tested",
            evidence=reason,
            owasp_ref=_OWASP_MISCONFIG,
        )
    ]


def _build_pinned_resolver(target: ValidatedTarget, base_resolver: DnsResolver) -> DnsResolver:
    """Reuse already-validated IPs for target.hostname; resolve other hosts safely."""
    pinned_host = target.hostname
    pinned_ips = list(target.resolved_ips)

    def _resolve(hostname: str, port: int) -> list[str]:
        if hostname.strip().lower().rstrip(".") == pinned_host:
            return list(pinned_ips)
        return base_resolver(hostname, port)

    return _resolve


async def _run_with_budget(
    category: CategoryName,
    coro,
    deadline: float,
) -> tuple[CategoryName, list[Finding]]:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return category, _make_unavailable_finding(
            category, "Scan deadline exceeded before check completed"
        )
    try:
        findings = await asyncio.wait_for(coro, timeout=remaining)
        return category, findings
    except asyncio.TimeoutError:
        logger.warning("Scanner '%s' timed out", category)
        return category, _make_unavailable_finding(
            category, "Scanner timed out within the 10-second scan budget"
        )
    except Exception:
        logger.exception("Scanner '%s' failed unexpectedly", category)
        return category, _make_unavailable_finding(
            category, "Scanner encountered an internal error and could not complete"
        )


def _build_invalid_cert_response(
    target_url: str,
    hostname: str,
    reason: str,
    settings: Settings,
) -> ScanResponse:
    """Return a 'Not rated' report when the main page has an invalid TLS certificate."""
    tls_finding = Finding(
        check_id="tls.invalid_https",
        title="No valid HTTPS",
        status="failed",
        deduction=DEDUCTIONS["tls.invalid_https"],
        evidence=f"Certificate validation failed for {hostname}: {reason}",
        owasp_ref="OWASP A04:2025 - Cryptographic Failures",
    )

    categories: dict[CategoryName, CategoryResult] = {}
    for cat in CATEGORY_ORDER:
        max_w = settings.category_max_weights[cat]
        if cat == "tls":
            categories[cat] = CategoryResult(
                score=0.0,
                max=max_w,
                is_low=True,
                issues=[tls_finding.title],
                findings=[tls_finding],
            )
        else:
            nt_finding = Finding(
                check_id=f"{cat}.unavailable",
                title=f"{cat} scan not tested (invalid HTTPS certificate)",
                status="not_tested",
                evidence="Main page could not be verified over HTTPS due to an invalid certificate",
                owasp_ref=_OWASP_MISCONFIG,
            )
            categories[cat] = CategoryResult(
                score=0.0,
                max=max_w,
                is_low=False,
                not_tested=[nt_finding.title],
                findings=[nt_finding],
            )

    safe_target = sanitize_url(target_url)
    return ScanResponse(
        target=safe_target,
        entered_url=safe_target,
        final_url=safe_target,
        redirected=False,
        scanned_at=datetime.now(timezone.utc),
        overall_score=None,
        rating="Not rated",
        incomplete=True,
        score_capped=False,
        cap_reason=None,
        categories=categories,
        low_security_aspects=["tls"],
        remediations=build_remediations([tls_finding]),
    )


async def run_scan(
    raw_url: str,
    *,
    include_exposure_checks: bool = False,
    authorized: bool = False,
    settings: Settings = DEFAULT_SETTINGS,
    resolver: DnsResolver | None = None,
    fetcher: SafeFetcher | None = None,
    cert_probe: CertProbeFn | None = None,
    legacy_probe: LegacyProbeFn | None = None,
) -> ScanResponse:
    """Validate target, fetch main page once, run 5 scanners concurrently, and score."""
    if include_exposure_checks and not authorized:
        raise AuthorizationRequiredError(
            "Exposure checks require explicit authorization (authorized=true)"
        )

    base_resolver = resolver or default_dns_resolver
    target = validate_url_and_resolve(raw_url, settings=settings, resolver=base_resolver)

    deadline = time.monotonic() + settings.scan_timeout_seconds
    active_fetcher = fetcher or SafeFetcher(
        settings=settings,
        resolver=_build_pinned_resolver(target, base_resolver),
    )

    # Fetch the main page ONCE; invalid cert returns a "Not rated" report,
    # while all other fetch failures raise and return an error.
    try:
        main_response = await active_fetcher.fetch(
            target.url,
            max_bytes=settings.max_html_bytes,
            follow_redirects=True,
            deadline=deadline,
        )
    except CertificateValidationError as exc:
        return _build_invalid_cert_response(
            target.url,
            target.hostname,
            str(exc),
            settings,
        )

    # If redirected to a different hostname, build a ValidatedTarget for TLS checks
    final_host = (urlsplit(main_response.final_url).hostname or target.hostname).lower()
    if final_host == target.hostname:
        tls_target = target
    else:
        tls_target = ValidatedTarget(
            url=main_response.final_url,
            scheme="https",
            hostname=final_host,
            port=443,
            resolved_ips=(main_response.pinned_ip,) if main_response.pinned_ip else target.resolved_ips,
            pinned_ip=main_response.pinned_ip or target.pinned_ip,
        )

    tasks = [
        _run_with_budget("headers", asyncio.to_thread(scan_headers, main_response), deadline),
        _run_with_budget("cookies", asyncio.to_thread(scan_cookies, main_response), deadline),
        _run_with_budget("frontend", asyncio.to_thread(scan_frontend, main_response), deadline),
        _run_with_budget(
            "tls",
            scan_tls(
                tls_target,
                settings=settings,
                fetcher=active_fetcher,
                deadline=deadline,
                cert_probe=cert_probe,
                legacy_probe=legacy_probe,
            ),
            deadline,
        ),
        _run_with_budget(
            "cors_exposure",
            scan_cors_exposure(
                main_response,
                active_fetcher,
                include_exposure_checks=include_exposure_checks,
                authorized=authorized,
                settings=settings,
                deadline=deadline,
            ),
            deadline,
        ),
    ]

    results = await asyncio.gather(*tasks)
    findings_by_category: dict[CategoryName, list[Finding]] = dict(results)

    sanitized_entered = sanitize_url(target.url)
    sanitized_final = sanitize_url(main_response.final_url)
    redirected = sanitized_entered != sanitized_final

    return build_scan_response(
        sanitized_final,
        findings_by_category,
        settings=settings,
        entered_url=sanitized_entered,
        final_url=sanitized_final,
        redirected=redirected,
    )
