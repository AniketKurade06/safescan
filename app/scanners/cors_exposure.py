"""CORS and root-exposure checks (all requests go through SafeFetcher)."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from app.config import DEFAULT_SETTINGS, Settings
from app.schemas import Finding
from app.scoring import DEDUCTIONS
from app.security.fetcher import FetchError, SafeFetcher, SafeResponse, ScanTimeoutError
from app.security.ssrf import SSRFError

_OWASP_MISCONFIG = "OWASP A05:2021 - Security Misconfiguration"

_SYNTHETIC_ORIGIN = "https://safescan-check.invalid"
_CHALLENGE_OR_UNAVAILABLE_STATUSES = {403, 429}

_ENV_LINE_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,}\s*=\s*\S+", re.MULTILINE)
_GIT_CONFIG_KEY_RE = re.compile(
    r"(?im)^\s*(?:repositoryformatversion|filemode|bare|logallrefupdates)\s*="
)
_DIR_LISTING_RE = re.compile(
    r"(?is)<title>\s*index of\s*/[^<]*</title>|<h1[^>]*>\s*index of\s*/"
)
_HTML_SNIFF_RE = re.compile(r"(?is)^\s*(?:<!doctype\s+html|<html\b|<head\b|<body\b)")
_SECURITY_TXT_CONTACT_RE = re.compile(r"(?im)^\s*contact\s*:\s*\S+")


def _base_origin(url: str) -> str:
    parsed = urlsplit(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _looks_like_html(resp: SafeResponse) -> bool:
    content_type = resp.headers.get("content-type", "").lower()
    if "text/html" in content_type or "application/xhtml+xml" in content_type:
        return True
    sample = resp.body[:512].decode("utf-8", errors="ignore")
    if _HTML_SNIFF_RE.search(sample):
        return True
    return False


def _is_confirmed_env(resp: SafeResponse) -> tuple[bool, list[str]]:
    """Confirm a real .env file by content, rejecting HTML/404/login pages."""
    if resp.status_code != 200 or _looks_like_html(resp):
        return False, []
    text = resp.body.decode("utf-8", errors="ignore")
    matches = _ENV_LINE_RE.findall(text)
    if len(matches) < 2:
        return False, []
    keys = [line.split("=", 1)[0].strip() for line in matches[:5]]
    return True, list(dict.fromkeys(keys))


def _is_confirmed_git_config(resp: SafeResponse) -> bool:
    """Confirm a real .git/config file by content, rejecting HTML/404/login pages."""
    if resp.status_code != 200 or _looks_like_html(resp):
        return False
    text = resp.body.decode("utf-8", errors="ignore")
    return "[core]" in text.lower() and bool(_GIT_CONFIG_KEY_RE.search(text))


def _is_confirmed_security_txt(resp: SafeResponse) -> bool:
    if resp.status_code != 200 or _looks_like_html(resp):
        return False
    text = resp.body.decode("utf-8", errors="ignore")
    return bool(_SECURITY_TXT_CONTACT_RE.search(text))


async def _check_cors(
    main_url: str,
    fetcher: SafeFetcher,
    settings: Settings,
    deadline: float | None,
) -> Finding:
    try:
        resp = await fetcher.fetch(
            main_url,
            headers={"Origin": _SYNTHETIC_ORIGIN},
            max_bytes=min(settings.max_exposure_bytes, 16 * 1024),
            follow_redirects=False,
            deadline=deadline,
        )
    except (SSRFError, ScanTimeoutError, FetchError) as exc:
        return Finding(
            check_id="cors.arbitrary_origin_credentials",
            title="CORS reflection check",
            status="not_tested",
            evidence=f"Could not complete CORS check: {exc}",
            owasp_ref=_OWASP_MISCONFIG,
        )

    if resp.status_code in _CHALLENGE_OR_UNAVAILABLE_STATUSES:
        return Finding(
            check_id="cors.arbitrary_origin_credentials",
            title="CORS reflection check",
            status="not_tested",
            evidence=f"CORS check blocked or rate-limited (HTTP {resp.status_code})",
            owasp_ref=_OWASP_MISCONFIG,
        )

    acao = resp.headers.get("access-control-allow-origin", "").strip()
    acac = resp.headers.get("access-control-allow-credentials", "").strip().lower()

    if acac == "true" and acao in {_SYNTHETIC_ORIGIN, "*"}:
        return Finding(
            check_id="cors.arbitrary_origin_credentials",
            title="Arbitrary origin allowed with credentials",
            status="failed",
            deduction=DEDUCTIONS["cors.arbitrary_origin_credentials"],
            evidence=f"Access-Control-Allow-Origin: {acao}; Access-Control-Allow-Credentials: true",
            owasp_ref=_OWASP_MISCONFIG,
        )

    if acao == "*" and acac != "true":
        return Finding(
            check_id="cors.wildcard_no_credentials",
            title="CORS wildcard without credentials",
            status="info",
            evidence="Access-Control-Allow-Origin: * (no credentials allowed; informational only)",
            owasp_ref=_OWASP_MISCONFIG,
        )

    return Finding(
        check_id="cors.safe",
        title="No unsafe CORS reflection detected",
        status="passed",
        evidence="Synthetic Origin was not reflected with Access-Control-Allow-Credentials: true",
        owasp_ref=_OWASP_MISCONFIG,
    )


def _check_directory_listing(main_response: SafeResponse) -> Finding:
    html = main_response.body.decode("utf-8", errors="ignore")
    if _DIR_LISTING_RE.search(html):
        return Finding(
            check_id="exposure.directory_listing",
            title="Directory listing enabled",
            status="failed",
            deduction=DEDUCTIONS["exposure.directory_listing"],
            evidence="Response contains 'Index of /' directory listing markup",
            owasp_ref=_OWASP_MISCONFIG,
        )
    return Finding(
        check_id="exposure.no_directory_listing",
        title="No directory listing detected",
        status="passed",
        evidence="No directory index signature found on target page",
        owasp_ref=_OWASP_MISCONFIG,
    )


async def _check_security_txt(
    origin: str,
    fetcher: SafeFetcher,
    settings: Settings,
    deadline: float | None,
) -> Finding:
    url = f"{origin}/.well-known/security.txt"
    try:
        resp = await fetcher.fetch(
            url,
            max_bytes=settings.max_exposure_bytes,
            follow_redirects=True,
            deadline=deadline,
        )
    except (SSRFError, ScanTimeoutError, FetchError) as exc:
        return Finding(
            check_id="exposure.no_security_txt",
            title="security.txt check",
            status="not_tested",
            evidence=f"Could not fetch {url}: {exc}",
            owasp_ref=_OWASP_MISCONFIG,
        )

    if resp.status_code in _CHALLENGE_OR_UNAVAILABLE_STATUSES:
        return Finding(
            check_id="exposure.no_security_txt",
            title="security.txt check",
            status="not_tested",
            evidence=f"{url} returned HTTP {resp.status_code} (challenge/rate-limit)",
            owasp_ref=_OWASP_MISCONFIG,
        )

    if _is_confirmed_security_txt(resp):
        return Finding(
            check_id="exposure.security_txt_present",
            title="security.txt present",
            status="passed",
            evidence=f"Valid security.txt with Contact directive found at {url}",
            owasp_ref=_OWASP_MISCONFIG,
        )

    return Finding(
        check_id="exposure.no_security_txt",
        title="No security.txt",
        status="failed",
        deduction=DEDUCTIONS["exposure.no_security_txt"],
        evidence=f"No valid security.txt found at {url} (HTTP {resp.status_code})",
        owasp_ref=_OWASP_MISCONFIG,
    )


async def _check_robots_txt(
    origin: str,
    fetcher: SafeFetcher,
    settings: Settings,
    deadline: float | None,
) -> Finding:
    url = f"{origin}/robots.txt"
    try:
        resp = await fetcher.fetch(
            url,
            max_bytes=settings.max_exposure_bytes,
            follow_redirects=True,
            deadline=deadline,
        )
    except (SSRFError, ScanTimeoutError, FetchError) as exc:
        return Finding(
            check_id="exposure.robots_txt",
            title="robots.txt (informational)",
            status="info",
            evidence=f"Could not fetch {url}: {exc}",
            owasp_ref=_OWASP_MISCONFIG,
        )

    if resp.status_code == 200 and not _looks_like_html(resp):
        text = resp.body.decode("utf-8", errors="ignore")
        disallow_count = len(re.findall(r"(?im)^\s*disallow\s*:", text))
        return Finding(
            check_id="exposure.robots_txt",
            title="robots.txt present (informational)",
            status="info",
            evidence=f"{url} present with {disallow_count} Disallow directive(s)",
            owasp_ref=_OWASP_MISCONFIG,
        )

    return Finding(
        check_id="exposure.robots_txt",
        title="robots.txt not present (informational)",
        status="info",
        evidence=f"{url} returned HTTP {resp.status_code}",
        owasp_ref=_OWASP_MISCONFIG,
    )


async def _check_sensitive_exposures(
    origin: str,
    fetcher: SafeFetcher,
    settings: Settings,
    deadline: float | None,
    *,
    include_exposure_checks: bool,
    authorized: bool,
) -> list[Finding]:
    # SPEC Rule 6: NEVER request /.env or /.git/config unless BOTH flags are true
    if not (include_exposure_checks and authorized):
        reason = (
            "Skipped (exposure checks are off by default and require authorization)"
        )
        return [
            Finding(
                check_id="exposure.env",
                title="/.env exposure check",
                status="skipped",
                evidence=reason,
                owasp_ref=_OWASP_MISCONFIG,
            ),
            Finding(
                check_id="exposure.git_config",
                title="/.git/config exposure check",
                status="skipped",
                evidence=reason,
                owasp_ref=_OWASP_MISCONFIG,
            ),
        ]

    findings: list[Finding] = []
    targets = (
        ("exposure.env", "/.env", "env"),
        ("exposure.git_config", "/.git/config", "git"),
    )
    exposed_evidence: list[str] = []

    for check_id, path, kind in targets:
        url = f"{origin}{path}"
        try:
            resp = await fetcher.fetch(
                url,
                max_bytes=settings.max_exposure_bytes,
                follow_redirects=False,
                deadline=deadline,
            )
        except (SSRFError, ScanTimeoutError, FetchError) as exc:
            findings.append(
                Finding(
                    check_id=check_id,
                    title=f"{path} exposure check",
                    status="not_tested",
                    evidence=f"Could not fetch {url}: {exc}",
                    owasp_ref=_OWASP_MISCONFIG,
                )
            )
            continue

        if resp.status_code in _CHALLENGE_OR_UNAVAILABLE_STATUSES:
            findings.append(
                Finding(
                    check_id=check_id,
                    title=f"{path} exposure check",
                    status="not_tested",
                    evidence=f"{url} returned HTTP {resp.status_code} (challenge/rate-limit)",
                    owasp_ref=_OWASP_MISCONFIG,
                )
            )
            continue

        if kind == "env":
            confirmed, keys = _is_confirmed_env(resp)
            if confirmed:
                # Report key names ONLY — never leak secret values
                exposed_evidence.append(f"/.env confirmed (keys: {', '.join(keys)})")
            else:
                findings.append(
                    Finding(
                        check_id="exposure.env_not_exposed",
                        title="No .env exposed",
                        status="passed",
                        evidence=f"{url} did not return confirmed .env content (HTTP {resp.status_code})",
                        owasp_ref=_OWASP_MISCONFIG,
                    )
                )
        else:
            if _is_confirmed_git_config(resp):
                exposed_evidence.append("/.git/config confirmed ([core] section present)")
            else:
                findings.append(
                    Finding(
                        check_id="exposure.git_not_exposed",
                        title="No .git/config exposed",
                        status="passed",
                        evidence=f"{url} did not return confirmed Git config content (HTTP {resp.status_code})",
                        owasp_ref=_OWASP_MISCONFIG,
                    )
                )

    if exposed_evidence:
        findings.insert(
            0,
            Finding(
                check_id="exposure.exposed_env_or_git",
                title="Exposed .env or .git",
                status="failed",
                deduction=DEDUCTIONS["exposure.exposed_env_or_git"],
                evidence="; ".join(exposed_evidence),
                owasp_ref=_OWASP_MISCONFIG,
            ),
        )

    return findings


async def scan_cors_exposure(
    main_response: SafeResponse,
    fetcher: SafeFetcher,
    *,
    include_exposure_checks: bool = False,
    authorized: bool = False,
    settings: Settings = DEFAULT_SETTINGS,
    deadline: float | None = None,
) -> list[Finding]:
    """Run CORS, directory listing, security.txt, robots.txt, and opt-in exposure checks."""
    origin = _base_origin(main_response.final_url)
    findings: list[Finding] = []

    findings.append(await _check_cors(main_response.final_url, fetcher, settings, deadline))
    findings.append(_check_directory_listing(main_response))
    findings.append(await _check_security_txt(origin, fetcher, settings, deadline))
    findings.append(await _check_robots_txt(origin, fetcher, settings, deadline))
    findings.extend(
        await _check_sensitive_exposures(
            origin,
            fetcher,
            settings,
            deadline,
            include_exposure_checks=include_exposure_checks,
            authorized=authorized,
        )
    )
    return findings
