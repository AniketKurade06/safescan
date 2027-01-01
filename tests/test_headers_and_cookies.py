"""Step 4a tests: headers and cookie scanners (mocked SafeResponse fixtures)."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from app.scanners import scan_cookies, scan_headers
from app.scoring import compute_scores
from app.security import SafeFetcher, SafeResponse


def _make_response(
    *,
    final_url: str = "https://example.com/",
    raw_headers: list[tuple[str, str]] | None = None,
    redirect_headers: list[tuple[str, list[tuple[str, str]]]] | None = None,
) -> SafeResponse:
    hdrs = raw_headers or []
    return SafeResponse(
        initial_url=final_url,
        final_url=final_url,
        status_code=200,
        headers={k.lower(): v for k, v in hdrs},
        raw_headers=hdrs,
        body=b"<html></html>",
        redirect_headers=redirect_headers or [],
    )


def _by_id(findings):
    return {f.check_id: f for f in findings}


# ---------------------------------------------------------------------------
# Headers scanner tests
# ---------------------------------------------------------------------------


def test_headers_all_strong_and_case_insensitive() -> None:
    resp = _make_response(
        raw_headers=[
            (
                "content-security-policy",
                "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
            ),
            ("strict-transport-security", "max-age=31536000; includeSubDomains"),
            ("X-CONTENT-TYPE-OPTIONS", "NOSNIFF"),
            ("Referrer-Policy", "strict-origin-when-cross-origin"),
            ("permissions-policy", "geolocation=()"),
            ("SERVER", "cloudflare"),
        ]
    )

    findings = scan_headers(resp)
    failed = [f for f in findings if f.status == "failed"]
    assert failed == []
    assert _by_id(findings)["headers.framing_protection"].status == "passed"
    assert all(f.owasp_ref for f in findings)


def test_headers_csp_frame_ancestors_counts_as_framing_protection() -> None:
    resp = _make_response(
        raw_headers=[
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'"),
            ("Strict-Transport-Security", "max-age=31536000"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "camera=()"),
        ]
    )
    findings = _by_id(scan_headers(resp))
    assert "headers.no_framing_protection" not in findings
    assert findings["headers.framing_protection"].status == "passed"


def test_headers_hsts_zero_max_age_and_http_only_fail() -> None:
    zero_resp = _make_response(
        final_url="https://example.com/",
        raw_headers=[("Strict-Transport-Security", "max-age=0; includeSubDomains")],
    )
    zero_findings = _by_id(scan_headers(zero_resp))
    assert zero_findings["headers.hsts_missing"].status == "failed"
    assert "max-age" in (zero_findings["headers.hsts_missing"].evidence or "")

    http_resp = _make_response(
        final_url="http://example.com/",
        raw_headers=[("Strict-Transport-Security", "max-age=31536000")],
    )
    http_findings = _by_id(scan_headers(http_resp))
    assert http_findings["headers.hsts_missing"].status == "failed"
    assert "HTTP" in (http_findings["headers.hsts_missing"].evidence or "")


def test_headers_weak_csp_and_version_leaks_under_headers() -> None:
    resp = _make_response(
        raw_headers=[
            ("Content-Security-Policy", "default-src 'self' *; script-src 'unsafe-inline'"),
            ("Strict-Transport-Security", "max-age=31536000"),
            ("X-Frame-Options", "DENY"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "camera=()"),
            ("Server", "nginx/1.24.0"),
            ("X-Powered-By", "Express/4.18.2"),
        ]
    )
    findings = _by_id(scan_headers(resp))
    assert findings["headers.csp_weak"].status == "failed"
    assert findings["headers.version_leak"].status == "failed"
    assert "nginx/1.24.0" in (findings["headers.version_leak"].evidence or "")

    # Ensure version leak deducts 0.1 under headers (2.5 - 0.4 - 0.1 = 2.0)
    scored = compute_scores(
        {
            "headers": scan_headers(resp),
            "tls": [],
            "cookies": [],
            "cors_exposure": [],
            "frontend": [],
        }
    )
    assert scored.categories["headers"].score == pytest.approx(2.0)


# ---------------------------------------------------------------------------
# Cookie scanner tests
# ---------------------------------------------------------------------------


def test_cookies_none_set_awards_full_marks() -> None:
    resp = _make_response(raw_headers=[])
    findings = scan_cookies(resp)
    assert len(findings) == 1
    assert findings[0].status == "passed"
    scored = compute_scores(
        {
            "headers": [],
            "tls": [],
            "cookies": findings,
            "cors_exposure": [],
            "frontend": [],
        }
    )
    assert scored.categories["cookies"].score == pytest.approx(1.5)


def test_cookies_reads_every_header_including_redirects_and_hides_values() -> None:
    secret_a = "SUPER_SECRET_SESSION_VALUE_AAA"
    secret_b = "SUPER_SECRET_TRACKING_VALUE_BBB"

    resp = _make_response(
        redirect_headers=[
            (
                "https://example.com/login",
                [("Set-Cookie", f"sessionid={secret_a}; Secure; SameSite=Lax")],
            )
        ],
        raw_headers=[
            ("set-cookie", f"tracker={secret_b}; HttpOnly; SameSite=None"),
        ],
    )

    findings = scan_cookies(resp)
    by_id = _by_id(findings)

    # sessionid lacks HttpOnly; tracker has SameSite=None without Secure
    assert by_id["cookies.missing_httponly"].status == "failed"
    assert "sessionid" in (by_id["cookies.missing_httponly"].evidence or "")
    assert by_id["cookies.missing_secure"].status == "failed"
    assert "tracker" in (by_id["cookies.missing_secure"].evidence or "")
    assert "SameSite=None without Secure" in (by_id["cookies.missing_secure"].evidence or "")
    # SameSite itself is NOT deducted when SameSite=None without Secure
    assert "cookies.missing_samesite" not in by_id

    # Cookie values must NEVER appear anywhere in findings
    combined = " ".join(f"{f.title} {f.evidence}" for f in findings)
    assert secret_a not in combined
    assert secret_b not in combined


def test_cookies_missing_samesite_and_fetcher_captures_redirect_cookies() -> None:
    class _RawByteStream(httpx.AsyncByteStream):
        def __init__(self, data: bytes) -> None:
            self._data = data

        async def __aiter__(self):
            yield self._data

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/start":
            return httpx.Response(
                302,
                headers=[
                    ("Location", "https://example.com/done"),
                    ("Set-Cookie", "hop_cookie=secret_hop_value; Path=/"),
                ],
            )
        return httpx.Response(
            200,
            headers=[
                ("Set-Cookie", "final_cookie=secret_final_value; Secure; HttpOnly; SameSite=Strict")
            ],
            stream=_RawByteStream(b"ok"),
        )

    transport = httpx.MockTransport(handler)
    fetcher = SafeFetcher(
        resolver=lambda host, port: ["93.184.216.34"],
        client_factory=lambda timeout: httpx.AsyncClient(
            transport=transport,
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        ),
    )

    resp = asyncio.run(fetcher.fetch("https://example.com/start"))
    findings = _by_id(scan_cookies(resp))

    assert findings["cookies.missing_secure"].status == "failed"
    assert findings["cookies.missing_httponly"].status == "failed"
    assert findings["cookies.missing_samesite"].status == "failed"
    assert "hop_cookie" in (findings["cookies.missing_secure"].evidence or "")
    combined = " ".join(f"{f.title} {f.evidence}" for f in findings.values())
    assert "secret_hop_value" not in combined
    assert "secret_final_value" not in combined
