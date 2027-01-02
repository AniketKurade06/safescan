"""Step 5 tests: orchestrator, rate limiter, and FastAPI endpoints."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.orchestrator import run_scan
from app.rate_limit import SlidingWindowRateLimiter
from app.scanners.tls import CertProbeResult, LegacyTlsResult
from app.security import SafeFetcher


class _RawStream(httpx.AsyncByteStream):
    def __init__(self, data: bytes) -> None:
        self._data = data

    async def __aiter__(self):
        yield self._data


def _mock_fetcher(main_fetch_count: list[int] | None = None) -> SafeFetcher:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/" and "Origin" not in request.headers:
            if main_fetch_count is not None:
                main_fetch_count.append(1)
            return httpx.Response(
                200,
                headers=[
                    ("Content-Type", "text/html"),
                    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                    ("Strict-Transport-Security", "max-age=31536000"),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Referrer-Policy", "no-referrer"),
                    ("Permissions-Policy", "camera=()"),
                ],
                stream=_RawStream(b"<html><body>Hello</body></html>"),
            )
        return httpx.Response(404, stream=_RawStream(b""))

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


def test_orchestrator_fetches_main_page_once_and_runs_all_categories() -> None:
    counts: list[int] = []
    fetcher = _mock_fetcher(main_fetch_count=counts)

    resp = asyncio.run(
        run_scan(
            "https://example.com/",
            resolver=lambda host, port: ["93.184.216.34"],
            fetcher=fetcher,
            cert_probe=lambda t, timeout: CertProbeResult(
                status="passed", protocol="TLSv1.3", evidence="Valid TLS 1.3"
            ),
            legacy_probe=lambda t, ver, label, timeout: LegacyTlsResult(
                version=label, status="passed", evidence=f"{label}: rejected"
            ),
        )
    )

    # 1 main HTTPS fetch + 1 HTTP redirect check inside tls.py (NOT duplicate HTML fetches)
    assert len(counts) == 2
    assert set(resp.categories.keys()) == {"headers", "tls", "cookies", "cors_exposure", "frontend"}
    assert resp.overall_score >= 9.0


def test_orchestrator_isolates_crashing_scanner_as_not_tested(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(response):
        raise RuntimeError("secret internal failure 10.0.0.99")

    monkeypatch.setattr("app.orchestrator.scan_headers", boom)

    resp = asyncio.run(
        run_scan(
            "https://example.com/",
            resolver=lambda host, port: ["93.184.216.34"],
            fetcher=_mock_fetcher(),
            cert_probe=lambda t, timeout: CertProbeResult(status="passed", evidence="ok"),
            legacy_probe=lambda t, ver, label, timeout: LegacyTlsResult(
                version=label, status="passed", evidence=f"{label}: rejected"
            ),
        )
    )

    assert resp.incomplete is True
    assert resp.categories["headers"].not_tested == ["headers scan unavailable"]
    # Other categories still succeeded normally
    assert resp.categories["cookies"].score == pytest.approx(1.5)
    assert "10.0.0.99" not in str(resp.model_dump())


def test_api_returns_400_for_ssrf_invalid_validation_and_unauthorized_exposure() -> None:
    app = create_app(
        settings=Settings(
            rate_limit_requests=20,
            trusted_proxy_count=0,
            allow_exposure_checks=True,
        )
    )
    client = TestClient(app)

    # SSRF targets -> 400 and no internal IP leaked in error body
    for blocked in ("http://127.0.0.1", "http://169.254.169.254"):
        r = client.post("/api/scan", json={"url": blocked})
        assert r.status_code == 400
        assert r.json()["detail"] == "This address is not allowed"
        assert "127.0.0.1" not in r.text
        assert "169.254.169.254" not in r.text
        assert "[redacted-ip]" not in r.text
        assert "Traceback" not in r.text

    # Unauthorised exposure checks -> 400
    r_unauth = client.post(
        "/api/scan",
        json={"url": "https://example.com", "include_exposure_checks": True, "authorized": False},
    )
    assert r_unauth.status_code == 400

    # Validation error (missing url / extra field) -> 400, NOT 422
    r_missing = client.post("/api/scan", json={})
    assert r_missing.status_code == 400
    r_extra = client.post("/api/scan", json={"url": "https://example.com", "foo": "bar"})
    assert r_extra.status_code == 400


def test_api_rate_limit_cannot_be_bypassed_by_spoofing_xff() -> None:
    now = [100.0]
    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60, clock=lambda: now[0])

    async def fake_scan(url, **kwargs):
        return await run_scan(
            url,
            resolver=lambda host, port: ["93.184.216.34"],
            fetcher=_mock_fetcher(),
            cert_probe=lambda t, timeout: CertProbeResult(status="passed", evidence="ok"),
            legacy_probe=lambda t, ver, label, timeout: LegacyTlsResult(
                version=label, status="passed", evidence=f"{label}: rejected"
            ),
            **{k: v for k, v in kwargs.items() if k != "settings"},
        )

    # Case 1: trusted_proxy_count=0 — X-Forwarded-For ignored completely
    app_direct = create_app(
        settings=Settings(trusted_proxy_count=0),
        rate_limiter=limiter,
        scan_runner=fake_scan,
    )
    client_direct = TestClient(app_direct)
    assert client_direct.post(
        "/api/scan", json={"url": "https://example.com"}, headers={"X-Forwarded-For": "1.1.1.1"}
    ).status_code == 200
    assert client_direct.post(
        "/api/scan", json={"url": "https://example.com"}, headers={"X-Forwarded-For": "2.2.2.2"}
    ).status_code == 200
    r_blocked = client_direct.post(
        "/api/scan", json={"url": "https://example.com"}, headers={"X-Forwarded-For": "3.3.3.3"}
    )
    assert r_blocked.status_code == 429
    assert "Retry-After" in r_blocked.headers

    # Case 2: trusted_proxy_count=1 (Render) — rightmost hop used, leftmost spoof ignored
    limiter_proxy = SlidingWindowRateLimiter(max_requests=1, window_seconds=60, clock=lambda: now[0])
    app_proxy = create_app(
        settings=Settings(trusted_proxy_count=1),
        rate_limiter=limiter_proxy,
        scan_runner=fake_scan,
    )
    client_proxy = TestClient(app_proxy)
    assert client_proxy.post(
        "/api/scan",
        json={"url": "https://example.com"},
        headers={"X-Forwarded-For": "spoofed-1, 203.0.113.10"},
    ).status_code == 200
    # Attacker spoofs a different leftmost IP, real proxy hop 203.0.113.10 stays the same
    r_spoof = client_proxy.post(
        "/api/scan",
        json={"url": "https://example.com"},
        headers={"X-Forwarded-For": "9.9.9.9, 203.0.113.10"},
    )
    assert r_spoof.status_code == 429


def test_invalid_certificate_on_main_page_returns_not_rated_report() -> None:
    import ssl

    def cert_fail_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("certificate has expired", request=request) from ssl.SSLCertVerificationError(
            "certificate has expired"
        )

    fetcher = SafeFetcher(
        resolver=lambda host, port: ["93.184.216.34"],
        client_factory=lambda timeout: httpx.AsyncClient(
            transport=httpx.MockTransport(cert_fail_handler),
            trust_env=False,
            follow_redirects=False,
            verify=True,
            timeout=timeout,
        ),
    )

    resp = asyncio.run(
        run_scan(
            "https://expired.example.com/",
            resolver=lambda host, port: ["93.184.216.34"],
            fetcher=fetcher,
        )
    )
    assert resp.overall_score is None
    assert resp.rating == "Not rated"
    assert resp.incomplete is True
    assert resp.low_security_aspects == ["tls"]
    assert resp.categories["tls"].issues == ["No valid HTTPS"]
    assert len(resp.remediations) == 1
    assert resp.remediations[0].issue == "No valid HTTPS"
    for cat in ("headers", "cookies", "cors_exposure", "frontend"):
        assert len(resp.categories[cat].not_tested) == 1


def test_api_returns_400_when_getaddrinfo_raises_ebusy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import errno
    import socket

    def fail_getaddrinfo(*args, **kwargs):
        raise OSError(errno.EBUSY, "Device or resource busy")

    monkeypatch.setattr(socket, "getaddrinfo", fail_getaddrinfo)

    app = create_app(
        settings=Settings(
            rate_limit_requests=20,
            trusted_proxy_count=0,
            allow_exposure_checks=True,
        )
    )
    client = TestClient(app)

    r = client.post("/api/scan", json={"url": "https://nonexistent.invalid"})
    assert r.status_code == 400
    assert r.json()["detail"] == "Could not resolve hostname"
    assert "Device or resource busy" not in r.text


def test_exposure_checks_disabled_by_default_returns_403() -> None:
    app = create_app(settings=Settings(rate_limit_requests=20, trusted_proxy_count=0))
    client = TestClient(app)

    cfg = client.get("/api/config")
    assert cfg.status_code == 200
    assert cfg.json() == {"allow_exposure_checks": False}

    r = client.post(
        "/api/scan",
        json={
            "url": "https://example.com",
            "include_exposure_checks": True,
            "authorized": True,
        },
    )
    assert r.status_code == 403

    app_enabled = create_app(
        settings=Settings(
            rate_limit_requests=20,
            trusted_proxy_count=0,
            allow_exposure_checks=True,
        )
    )
    client_enabled = TestClient(app_enabled)
    assert client_enabled.get("/api/config").json() == {"allow_exposure_checks": True}


def test_security_headers_sent_on_all_responses_without_unsafe_inline() -> None:
    from pathlib import Path

    app = create_app()
    client = TestClient(app)

    for method, path, kwargs in (
        ("GET", "/", {}),
        ("GET", "/health", {}),
        ("GET", "/api/config", {}),
        ("POST", "/api/scan", {"json": {}}),
    ):
        resp = client.request(method, path, **kwargs)
        csp = resp.headers.get("content-security-policy", "")
        assert "default-src 'self'" in csp
        assert "frame-ancestors 'none'" in csp
        assert "unsafe-inline" not in csp
        assert resp.headers.get("x-content-type-options") == "nosniff"
        assert resp.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
        assert "camera=()" in resp.headers.get("permissions-policy", "")

    html = (Path(__file__).resolve().parent.parent / "static" / "index.html").read_text(
        encoding="utf-8"
    )
    assert "style=" not in html.lower()
    assert "<style" not in html.lower()
    assert 'id="exposure-options" class="checkboxes hidden"' in html


def test_api_docs_and_openapi_disabled() -> None:
    app = create_app()
    client = TestClient(app)

    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


def test_dev_dependencies_and_gitignore_rules() -> None:
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    reqs = (root / "requirements.txt").read_text(encoding="utf-8")
    dev_reqs = (root / "requirements-dev.txt").read_text(encoding="utf-8")
    gitignore = (root / ".gitignore").read_text(encoding="utf-8")

    assert "pytest" not in reqs.lower()
    assert "pytest" in dev_reqs.lower()
    assert ".env.*" in gitignore.splitlines()
    assert "!.env.example" in gitignore.splitlines()


def test_static_ui_served_and_never_uses_unsafe_html_sinks() -> None:
    from pathlib import Path

    app = create_app()
    client = TestClient(app)
    r = client.get("/")
    assert r.status_code == 200
    assert "SafeScan" in r.text

    js = (Path(__file__).resolve().parent.parent / "static" / "app.js").read_text(encoding="utf-8")
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
        assert forbidden not in js
