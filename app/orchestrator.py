"""Scan orchestrator: fetches main page once and runs scanners concurrently."""

from __future__ import annotations

import asyncio
import logging
import time
from urllib.parse import urlsplit

from app.config import DEFAULT_SETTINGS, Settings
from app.scanners.cookies import scan_cookies
from app.scanners.cors_exposure import scan_cors_exposure
from app.scanners.frontend import scan_frontend
from app.scanners.headers import scan_headers
from app.scanners.tls import CertProbeFn, LegacyProbeFn, scan_tls
from app.schemas import CategoryName, Finding, ScanResponse
from app.scoring import build_scan_response
from app.security.fetcher import SafeFetcher
from app.security.ssrf import (
    DnsResolver,
    ValidatedTarget,
    default_dns_resolver,
    validate_url_and_resolve,
)

logger = logging.getLogger("safescan.orchestrator")

_OWASP_MISCONFIG = "OWASP A05:2021 - Security Misconfiguration"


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

    # Fetch the main page ONCE; if this fails, raise and return no score.
    main_response = await active_fetcher.fetch(
        target.url,
        max_bytes=settings.max_html_bytes,
        follow_redirects=True,
        deadline=deadline,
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

    return build_scan_response(
        main_response.final_url,
        findings_by_category,
        settings=settings,
    )
