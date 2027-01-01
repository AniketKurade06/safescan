"""Step 4c tests: CORS/exposure and frontend scanners (mocked SafeFetcher)."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from app.scanners import scan_cors_exposure, scan_frontend
from app.scoring import compute_scores
from app.security import SafeFetcher, SafeResponse


class _RawStream(httpx.AsyncByteStream):
    def __init__(self, data: bytes) -> None:
        self._data = data

    async def __aiter__(self):
        yield self._data


def _main_response(
    url: str = "https://example.com/",
    body: bytes = b"<html><body>Hello</body></html>",
) -> SafeResponse:
    return SafeResponse(
        initial_url=url,
        final_url=url,
        status_code=200,
        headers={"content-type": "text/html"},
        raw_headers=[("content-type", "text/html")],
        body=body,
    )


def _make_fetcher(handler) -> SafeFetcher:
    transport = httpx.MockTransport(handler)
    return SafeFetcher(
        resolver=lambda host, port: ["93.184.216.34"],
        client_factory=lambda timeout: httpx.AsyncClient(
            transport=transport,
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        ),
    )


def _by_id(findings):
    return {f.check_id: f for f in findings}


# ---------------------------------------------------------------------------
# CORS & Exposure tests
# ---------------------------------------------------------------------------


def test_exposure_checks_do_not_send_requests_unless_both_flags_true() -> None:
    requested_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_paths.append(request.url.path)
        return httpx.Response(404, stream=_RawStream(b"not found"))

    fetcher = _make_fetcher(handler)

    for inc, auth in ((False, False), (True, False), (False, True)):
        requested_paths.clear()
        findings = asyncio.run(
            scan_cors_exposure(
                _main_response(),
                fetcher,
                include_exposure_checks=inc,
                authorized=auth,
            )
        )
        assert "/.env" not in requested_paths
        assert "/.git/config" not in requested_paths
        by_id = _by_id(findings)
        assert by_id["exposure.env"].status == "skipped"
        assert by_id["exposure.git_config"].status == "skipped"


def test_exposure_confirms_by_content_rejects_200_html_and_custom_404() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path in ("/.env", "/.git/config"):
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                stream=_RawStream(b"<!doctype html><html><body>Login or 404</body></html>"),
            )
        if request.url.path == "/.well-known/security.txt":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/plain"},
                stream=_RawStream(b"Contact: mailto:sec@example.com\n"),
            )
        return httpx.Response(200, stream=_RawStream(b"User-agent: *\nDisallow: /admin\n"))

    findings = asyncio.run(
        scan_cors_exposure(
            _main_response(),
            _make_fetcher(handler),
            include_exposure_checks=True,
            authorized=True,
        )
    )
    by_id = _by_id(findings)
    assert "exposure.exposed_env_or_git" not in by_id
    assert by_id["exposure.env_not_exposed"].status == "passed"
    assert by_id["exposure.git_not_exposed"].status == "passed"
    assert by_id["exposure.security_txt_present"].status == "passed"
    assert by_id["exposure.robots_txt"].status == "info"


def test_exposure_confirmed_env_caps_score_and_hides_values() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.env":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/plain"},
                stream=_RawStream(b"DB_HOST=db.internal\nDB_PASSWORD=super_secret_env_pw\n"),
            )
        return httpx.Response(404, stream=_RawStream(b""))

    findings = asyncio.run(
        scan_cors_exposure(
            _main_response(),
            _make_fetcher(handler),
            include_exposure_checks=True,
            authorized=True,
        )
    )
    by_id = _by_id(findings)
    assert by_id["exposure.exposed_env_or_git"].status == "failed"
    assert "super_secret_env_pw" not in (by_id["exposure.exposed_env_or_git"].evidence or "")
    assert "DB_PASSWORD" in (by_id["exposure.exposed_env_or_git"].evidence or "")

    scored = compute_scores(
        {"headers": [], "tls": [], "cookies": [], "cors_exposure": findings, "frontend": []}
    )
    assert scored.overall_score == 3.4
    assert scored.score_capped is True


def test_exposure_403_429_and_timeout_are_not_tested() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.env":
            return httpx.Response(403, stream=_RawStream(b"cf challenge"))
        if request.url.path == "/.git/config":
            return httpx.Response(429, stream=_RawStream(b"rate limited"))
        if request.url.path == "/.well-known/security.txt":
            raise httpx.ConnectTimeout("timeout", request=request)
        return httpx.Response(200, stream=_RawStream(b""))

    findings = asyncio.run(
        scan_cors_exposure(
            _main_response(),
            _make_fetcher(handler),
            include_exposure_checks=True,
            authorized=True,
        )
    )
    by_id = _by_id(findings)
    assert by_id["exposure.env"].status == "not_tested"
    assert by_id["exposure.git_config"].status == "not_tested"
    assert by_id["exposure.no_security_txt"].status == "not_tested"


def test_cors_reflection_with_credentials_vs_wildcard_without() -> None:
    def reflected_handler(request: httpx.Request) -> httpx.Response:
        origin = request.headers.get("Origin")
        if origin:
            return httpx.Response(
                200,
                headers={
                    "Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Credentials": "true",
                },
                stream=_RawStream(b""),
            )
        return httpx.Response(404, stream=_RawStream(b""))

    reflected = _by_id(
        asyncio.run(scan_cors_exposure(_main_response(), _make_fetcher(reflected_handler)))
    )
    assert reflected["cors.arbitrary_origin_credentials"].status == "failed"

    def wildcard_handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("Origin"):
            return httpx.Response(
                200,
                headers={"Access-Control-Allow-Origin": "*"},
                stream=_RawStream(b""),
            )
        return httpx.Response(404, stream=_RawStream(b""))

    wildcard = _by_id(
        asyncio.run(scan_cors_exposure(_main_response(), _make_fetcher(wildcard_handler)))
    )
    assert "cors.arbitrary_origin_credentials" not in wildcard
    assert wildcard["cors.wildcard_no_credentials"].status == "info"


def test_cors_check_does_not_fail_on_large_body() -> None:
    class _LargeExplodingStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            raise AssertionError("CORS check must not download the response body")
            yield b""  # pragma: no cover

    def handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("Origin"):
            return httpx.Response(
                200,
                headers={"Content-Length": "500000"},
                stream=_LargeExplodingStream(),
            )
        return httpx.Response(404, stream=_RawStream(b""))

    findings = _by_id(
        asyncio.run(scan_cors_exposure(_main_response(), _make_fetcher(handler)))
    )
    assert findings["cors.safe"].status == "passed"


# ---------------------------------------------------------------------------
# Frontend scanner tests
# ---------------------------------------------------------------------------


def test_frontend_masks_secrets_and_ignores_publishable_keys() -> None:
    secret = "sk_live_1234567890abcdef9999"
    pub = "pk_live_1234567890abcdef9999"
    html = f"""
    <html>
      <body>
        <script src="https://cdn.example.com/app.js"></script>
        <script>
          const stripePub = "{pub}";
          const stripeSecret = "{secret}";
        </script>
      </body>
    </html>
    """.encode()

    findings = scan_frontend(_main_response("https://example.com/", html))
    by_id = _by_id(findings)
    assert by_id["frontend.secret_exposed"].status == "failed"
    ev = by_id["frontend.secret_exposed"].evidence or ""
    assert secret not in ev
    assert "****" in ev

    # Publishable key alone must NOT trigger secret finding
    pub_html = f'<script>const stripePub = "{pub}";</script>'.encode()
    pub_findings = _by_id(scan_frontend(_main_response("https://example.com/", pub_html)))
    assert "frontend.secret_exposed" not in pub_findings
    assert pub_findings["frontend.no_secret_exposed"].status == "passed"


def test_frontend_mixed_content_ignores_a_links_and_http_pages() -> None:
    html_links_only = b"""
    <html><body>
      <a href="http://other.example.com/">External link</a>
      <link rel="canonical" href="http://example.com/page">
      <script src="https://cdn.example.com/safe.js"></script>
    </body></html>
    """
    https_clean = _by_id(scan_frontend(_main_response("https://example.com/", html_links_only)))
    assert "frontend.mixed_content" not in https_clean
    assert https_clean["frontend.no_mixed_content"].status == "passed"

    html_mixed = b'<script src="http://insecure.example.com/a.js"></script>'
    https_mixed = _by_id(scan_frontend(_main_response("https://example.com/", html_mixed)))
    assert https_mixed["frontend.mixed_content"].status == "failed"

    # On an HTTP page, mixed content is NOT counted
    http_page = _by_id(scan_frontend(_main_response("http://example.com/", html_mixed)))
    assert "frontend.mixed_content" not in http_page
    assert http_page["frontend.mixed_content_na"].status == "info"


def test_frontend_stack_trace_and_risky_comment() -> None:
    html = b"""
    <html><body>
      <!-- TODO: remove staging admin endpoint before launch -->
      <pre>Traceback (most recent call last):</pre>
    </body></html>
    """
    findings = _by_id(scan_frontend(_main_response("https://example.com/", html)))
    assert findings["frontend.stack_trace_or_comment"].status == "failed"
    ev = findings["frontend.stack_trace_or_comment"].evidence or ""
    assert "Python traceback" in ev
    assert "risky HTML comment" in ev
