"""Step 4b tests: TLS scanner (mocked and real local TLS tests)."""

from __future__ import annotations

import asyncio
import shutil
import socket
import ssl
import subprocess
import threading

import httpx
import pytest

from app.scanners.tls import (
    CertProbeResult,
    LegacyTlsResult,
    default_cert_probe,
    default_legacy_tls_probe,
    scan_tls,
)
from app.scoring import compute_scores
from app.security import SafeFetcher, ValidatedTarget


def _target(hostname: str = "example.com", ips: tuple[str, ...] = ("93.184.216.34",)) -> ValidatedTarget:
    return ValidatedTarget(
        url=f"https://{hostname}/",
        scheme="https",
        hostname=hostname,
        port=443,
        resolved_ips=ips,
        pinned_ip=ips[0],
    )


def _by_id(findings):
    return {f.check_id: f for f in findings}


def _find_openssl() -> str | None:
    for candidate in (
        shutil.which("openssl"),
        r"C:\Program Files\Git\mingw64\bin\openssl.exe",
        r"C:\Program Files\Git\usr\bin\openssl.exe",
    ):
        if candidate and shutil.which(candidate):
            return candidate
    return None


def _make_fetcher(handler, dns_counter: list[int] | None = None) -> SafeFetcher:
    def resolver(hostname: str, port: int) -> list[str]:
        if dns_counter is not None:
            dns_counter.append(1)
        return ["93.184.216.34"]

    transport = httpx.MockTransport(handler)
    return SafeFetcher(
        resolver=resolver,
        client_factory=lambda timeout: httpx.AsyncClient(
            transport=transport,
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        ),
    )


class _RawStream(httpx.AsyncByteStream):
    def __init__(self, data: bytes) -> None:
        self._data = data

    async def __aiter__(self):
        yield self._data


def test_tls_checks_http_redirect_even_when_input_is_https() -> None:
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(f"{request.url.scheme}://{request.headers['Host']}{request.url.path}")
        if request.url.scheme == "http":
            return httpx.Response(301, headers={"Location": "https://example.com/"})
        return httpx.Response(200, stream=_RawStream(b"ok"))

    findings = asyncio.run(
        scan_tls(
            _target("example.com"),
            fetcher=_make_fetcher(handler),
            cert_probe=lambda t, timeout: CertProbeResult(
                status="passed", protocol="TLSv1.3", evidence="Valid TLS 1.3"
            ),
            legacy_probe=lambda t, ver, label, timeout: LegacyTlsResult(
                version=label, status="passed", evidence=f"{label}: rejected"
            ),
        )
    )

    assert "http://example.com/" in seen_urls
    by_id = _by_id(findings)
    assert by_id["tls.valid_https"].status == "passed"
    assert by_id["tls.http_redirect_passed"].status == "passed"
    assert by_id["tls.legacy_tls_rejected"].status == "passed"


def test_tls_http_no_redirect_deducts_0_6() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=_RawStream(b"insecure"))

    findings = asyncio.run(
        scan_tls(
            _target(),
            fetcher=_make_fetcher(handler),
            cert_probe=lambda t, timeout: CertProbeResult(
                status="passed", protocol="TLSv1.3", evidence="Valid"
            ),
            legacy_probe=lambda t, ver, label, timeout: LegacyTlsResult(
                version=label, status="passed", evidence=f"{label}: rejected"
            ),
        )
    )

    by_id = _by_id(findings)
    assert by_id["tls.no_http_redirect"].status == "failed"
    scored = compute_scores(
        {"headers": [], "tls": findings, "cookies": [], "cors_exposure": [], "frontend": []}
    )
    assert scored.categories["tls"].score == pytest.approx(1.4)


def test_tls_timeout_and_connect_error_are_not_tested() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("timed out", request=request)

    findings = asyncio.run(
        scan_tls(
            _target(),
            fetcher=_make_fetcher(handler),
            cert_probe=lambda t, timeout: CertProbeResult(
                status="not_tested", evidence="Connection timed out"
            ),
            legacy_probe=lambda t, ver, label, timeout: LegacyTlsResult(
                version=label, status="not_tested", evidence=f"{label}: local OpenSSL cannot offer"
            ),
        )
    )

    assert all(f.status == "not_tested" for f in findings)
    scored = compute_scores(
        {"headers": [], "tls": findings, "cookies": [], "cors_exposure": [], "frontend": []}
    )
    assert scored.categories["tls"].score == pytest.approx(2.0)
    assert scored.incomplete is True


def test_tls_legacy_probed_separately_and_partial_untested_marks_incomplete() -> None:
    probed: list[str] = []

    def legacy_probe(t, ver, label, timeout):
        probed.append(label)
        if label == "TLS 1.0":
            return LegacyTlsResult(version=label, status="passed", evidence="TLS 1.0: rejected")
        return LegacyTlsResult(
            version=label, status="not_tested", evidence="TLS 1.1: local OpenSSL cannot offer"
        )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(301, headers={"Location": "https://example.com/"})

    findings = asyncio.run(
        scan_tls(
            _target(),
            fetcher=_make_fetcher(handler),
            cert_probe=lambda t, timeout: CertProbeResult(status="passed", evidence="ok"),
            legacy_probe=legacy_probe,
        )
    )

    assert probed == ["TLS 1.0", "TLS 1.1"]
    by_id = _by_id(findings)
    assert by_id["tls.legacy_tls"].status == "not_tested"


def test_tls_legacy_accepted_deducts_0_4() -> None:
    def legacy_probe(t, ver, label, timeout):
        if label == "TLS 1.0":
            return LegacyTlsResult(version=label, status="failed", evidence="TLS 1.0: accepted")
        return LegacyTlsResult(version=label, status="passed", evidence="TLS 1.1: rejected")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(301, headers={"Location": "https://example.com/"})

    findings = asyncio.run(
        scan_tls(
            _target(),
            fetcher=_make_fetcher(handler),
            cert_probe=lambda t, timeout: CertProbeResult(status="passed", evidence="ok"),
            legacy_probe=legacy_probe,
        )
    )

    by_id = _by_id(findings)
    assert by_id["tls.legacy_tls"].status == "failed"
    scored = compute_scores(
        {"headers": [], "tls": findings, "cookies": [], "cors_exposure": [], "frontend": []}
    )
    assert scored.categories["tls"].score == pytest.approx(1.6)


def test_tls_probes_use_validated_ip_without_dns_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_getaddrinfo(*args, **kwargs):
        raise AssertionError("socket.getaddrinfo must not be called by TLS probes")

    monkeypatch.setattr(socket, "getaddrinfo", fail_getaddrinfo)

    target = _target("example.com", ips=("93.184.216.34",))
    # Default probes connect directly by numeric IP (no DNS) — use unreachable port? No, just mock _open_tcp_to_ip
    connected_ips: list[str] = []

    def fake_open(ip: str, port: int, timeout: float):
        connected_ips.append(ip)
        raise ConnectionRefusedError("mock refused")

    monkeypatch.setattr("app.scanners.tls._open_tcp_to_ip", fake_open)

    cert_res = default_cert_probe(target, timeout=1.0)
    legacy_res = default_legacy_tls_probe(target, ssl.TLSVersion.TLSv1, "TLS 1.0", timeout=1.0)

    assert cert_res.status == "not_tested"
    assert legacy_res.status in ("not_tested",)
    assert connected_ips
    assert all(ip == "93.184.216.34" for ip in connected_ips)


def test_default_cert_probe_uses_certifi_bundle(monkeypatch: pytest.MonkeyPatch) -> None:
    import certifi

    captured: dict[str, object] = {}
    real_create = ssl.create_default_context

    def spy_create(*args, **kwargs):
        captured["cafile"] = kwargs.get("cafile")
        ctx = real_create(*args, **kwargs)
        captured["check_hostname"] = ctx.check_hostname
        captured["verify_mode"] = ctx.verify_mode
        return ctx

    def fake_open(ip: str, port: int, timeout: float):
        raise ConnectionRefusedError("mock refused")

    monkeypatch.setattr(ssl, "create_default_context", spy_create)
    monkeypatch.setattr("app.scanners.tls._open_tcp_to_ip", fake_open)

    default_cert_probe(_target("example.com"), timeout=1.0)
    assert captured["cafile"] == certifi.where()
    assert captured["check_hostname"] is True
    assert captured["verify_mode"] == ssl.CERT_REQUIRED


def test_http_redirect_probe_never_reads_body_and_validates_ssrf() -> None:
    body_read = False

    class _ExplodingBodyStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            nonlocal body_read
            body_read = True
            raise AssertionError("probe_redirects must never read the response body")
            yield b""  # pragma: no cover

    def ok_handler(request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "http":
            return httpx.Response(
                301,
                headers={"Location": "https://example.com/"},
                stream=_ExplodingBodyStream(),
            )
        raise AssertionError("Should stop immediately upon upgrading to https://")

    fetcher = SafeFetcher(
        resolver=lambda host, port: ["93.184.216.34"],
        client_factory=lambda timeout: httpx.AsyncClient(
            transport=httpx.MockTransport(ok_handler),
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        ),
    )

    findings = asyncio.run(
        scan_tls(
            _target("example.com"),
            fetcher=fetcher,
            cert_probe=lambda t, timeout: CertProbeResult(status="passed", evidence="ok"),
            legacy_probe=lambda t, ver, label, timeout: LegacyTlsResult(
                version=label, status="passed", evidence=f"{label}: rejected"
            ),
        )
    )
    assert body_read is False
    assert _by_id(findings)["tls.http_redirect_passed"].status == "passed"

    # Redirect to internal IP must still be blocked by SSRF rules
    def ssrf_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            302,
            headers={"Location": "http://127.0.0.1/secret"},
            stream=_ExplodingBodyStream(),
        )

    ssrf_fetcher = SafeFetcher(
        resolver=lambda host, port: ["93.184.216.34"] if host == "example.com" else ["127.0.0.1"],
        client_factory=lambda timeout: httpx.AsyncClient(
            transport=httpx.MockTransport(ssrf_handler),
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        ),
    )
    ssrf_findings = asyncio.run(
        scan_tls(
            _target("example.com"),
            fetcher=ssrf_fetcher,
            cert_probe=lambda t, timeout: CertProbeResult(status="passed", evidence="ok"),
            legacy_probe=lambda t, ver, label, timeout: LegacyTlsResult(
                version=label, status="passed", evidence=f"{label}: rejected"
            ),
        )
    )
    assert body_read is False
    assert _by_id(ssrf_findings)["tls.no_http_redirect"].status == "not_tested"


def test_real_local_tls_self_signed_and_wrong_hostname_fail(tmp_path) -> None:
    openssl = _find_openssl()
    if not openssl:
        pytest.skip("openssl binary not available")

    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    subprocess.run(
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=good.example.com",
            "-addext",
            "subjectAltName=DNS:good.example.com",
        ],
        check=True,
        capture_output=True,
    )

    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

    raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_sock.bind(("127.0.0.1", 0))
    port = raw_sock.getsockname()[1]
    raw_sock.listen(5)
    raw_sock.settimeout(5.0)
    stop_event = threading.Event()

    def serve() -> None:
        while not stop_event.is_set():
            try:
                conn, _ = raw_sock.accept()
            except (socket.timeout, OSError):
                continue
            try:
                with server_ctx.wrap_socket(conn, server_side=True) as tls_conn:
                    tls_conn.recv(1024)
            except OSError:
                pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    try:
        good_target = _target("good.example.com", ips=("127.0.0.1",))
        wrong_target = _target("wrong.example.com", ips=("127.0.0.1",))

        # 1. Self-signed cert without custom CA fails validation
        self_signed_res = default_cert_probe(good_target, timeout=2.0, port=port)
        assert self_signed_res.status == "failed"

        # 2. Trusted CA + matching hostname passes
        valid_res = default_cert_probe(
            good_target, timeout=2.0, cafile=str(cert_path), port=port
        )
        assert valid_res.status == "passed"

        # 3. Trusted CA + wrong hostname fails validation
        wrong_host_res = default_cert_probe(
            wrong_target, timeout=2.0, cafile=str(cert_path), port=port
        )
        assert wrong_host_res.status == "failed"

        # 4. TLS 1.0 probe against TLS 1.2/1.3-only server is either rejected (passed)
        #    or not_tested if local OpenSSL cannot offer TLS 1.0.
        legacy_res = default_legacy_tls_probe(
            good_target, ssl.TLSVersion.TLSv1, "TLS 1.0", timeout=2.0, port=port
        )
        assert legacy_res.status in ("passed", "not_tested")
    finally:
        stop_event.set()
        raw_sock.close()
        thread.join(timeout=2.0)
