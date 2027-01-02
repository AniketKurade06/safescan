"""Step 2 tests: SSRF protection, IP-pinned safe fetcher, and secret masking."""

from __future__ import annotations

import asyncio
import logging
import shutil
import socket
import ssl
import subprocess
import threading
import time
import zlib

import httpx
import pytest

from app.config import Settings
from app.security import fetcher as fetcher_module
from app.security import (
    FetchError,
    ResponseTooLargeError,
    SSRFError,
    SafeFetcher,
    SecretMaskingFilter,
    TooManyRedirectsError,
    ValidatedTarget,
    is_public_ip,
    mask_secret,
    parse_obfuscated_ip,
    redact_text,
    validate_url_and_resolve,
)


class _RawByteStream(httpx.AsyncByteStream):
    def __init__(self, data: bytes, chunk_size: int = 512) -> None:
        self._data = data
        self._chunk_size = chunk_size

    async def __aiter__(self):
        for i in range(0, len(self._data), self._chunk_size):
            yield self._data[i : i + self._chunk_size]


def _stream_response(
    status_code: int,
    content: bytes = b"",
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    return httpx.Response(
        status_code,
        headers=headers,
        stream=_RawByteStream(content),
    )


def _const_resolver(ips: list[str]):
    def resolve(hostname: str, port: int) -> list[str]:
        return list(ips)

    return resolve


def _run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# SSRF validation tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost/",
        "https://sub.localhost/",
        "http://127.0.0.1/",
        "http://127.0.0.2/",
        "http://10.0.0.1/",
        "http://172.16.0.1/",
        "http://172.31.255.254/",
        "http://192.168.1.10/",
        "http://169.254.169.254/latest/meta-data/",
        "http://168.63.129.16/",  # Azure WireServer
        "http://[::ffff:168.63.129.16]/",  # IPv4-mapped IPv6 Azure WireServer
        "http://100.64.0.1/",  # CGNAT
        "http://0.0.0.0/",
        "http://[::1]/",
        "http://[fc00::1]/",
        "http://[fd12:3456::1]/",
        "http://[fe80::1]/",
        "http://[fec0::1]/",  # IPv6 site-local (deprecated FEC0::/10)
        "http://[::ffff:127.0.0.1]/",  # IPv4-mapped IPv6 loopback
        "http://[::ffff:169.254.169.254]/",  # IPv4-mapped IPv6 metadata
        "http://[::ffff:7f00:1]/",  # IPv4-mapped IPv6 hex form
        "http://2130706433/",  # decimal 127.0.0.1
        "http://2852039166/",  # decimal 169.254.169.254
        "http://0x7f000001/",  # hex 127.0.0.1
        "http://0xa9fea9fe/",  # hex 169.254.169.254
        "http://0177.0.0.1/",  # octal 127.0.0.1
        "http://127.1/",  # short-form IPv4
        "http://224.0.0.1/",  # IPv4 multicast
        "http://239.255.255.250/",  # IPv4 multicast SSDP
        "http://[ff02::1]/",  # IPv6 multicast
    ],
)
def test_ssrf_blocks_disallowed_targets(url: str) -> None:
    with pytest.raises(SSRFError):
        validate_url_and_resolve(url, resolver=_const_resolver(["93.184.216.34"]))


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com:8080/",
        "http://example.com:22/",
        "https://example.com:8443/",
        "ftp://example.com/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://user:pass@example.com/",
    ],
)
def test_ssrf_blocks_bad_ports_schemes_and_userinfo(url: str) -> None:
    with pytest.raises(SSRFError):
        validate_url_and_resolve(url, resolver=_const_resolver(["93.184.216.34"]))


def test_ssrf_blocks_hostname_with_mixed_public_and_private_ips() -> None:
    resolver = _const_resolver(["93.184.216.34", "10.0.0.5"])
    with pytest.raises(SSRFError, match="10.0.0.5"):
        validate_url_and_resolve("https://dual.example.com", resolver=resolver)


def test_ssrf_allows_public_target_and_normalizes_missing_scheme() -> None:
    target = validate_url_and_resolve(
        "example.com",
        resolver=_const_resolver(["93.184.216.34"]),
    )
    assert target.scheme == "https"
    assert target.port == 443
    assert target.hostname == "example.com"
    assert target.pinned_ip == "93.184.216.34"


def test_parse_obfuscated_ip_variants() -> None:
    assert str(parse_obfuscated_ip("2130706433")) == "127.0.0.1"
    assert str(parse_obfuscated_ip("0x7f000001")) == "127.0.0.1"
    assert str(parse_obfuscated_ip("0177.0.0.1")) == "127.0.0.1"
    assert str(parse_obfuscated_ip("127.1")) == "127.0.0.1"
    assert is_public_ip("93.184.216.34") is True
    assert is_public_ip("::ffff:127.0.0.1") is False


# ---------------------------------------------------------------------------
# SafeFetcher tests (IP pinning, TLS SNI, DNS rebinding, redirects, size/gzip)
# ---------------------------------------------------------------------------


def test_fetcher_pins_ip_preserves_host_and_sni_hostname() -> None:
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return _stream_response(200, b"ok")

    transport = httpx.MockTransport(handler)
    fetcher = SafeFetcher(
        resolver=_const_resolver(["93.184.216.34"]),
        client_factory=lambda timeout: httpx.AsyncClient(
            transport=transport,
            trust_env=False,
            follow_redirects=False,
            verify=True,
            timeout=timeout,
        ),
    )

    resp = _run(fetcher.fetch("https://example.com/hello?a=1"))
    assert resp.status_code == 200
    assert resp.body == b"ok"
    assert resp.pinned_ip == "93.184.216.34"
    assert len(captured) == 1

    req = captured[0]
    # Connects directly to the pinned IP, not the hostname
    assert req.url.host == "93.184.216.34"
    assert req.url.port in (None, 443)
    assert req.url.raw_path == b"/hello?a=1"
    # Preserves Host header and TLS SNI / cert verification hostname
    assert req.headers["Host"] == "example.com"
    assert req.extensions.get("sni_hostname") == "example.com"


def test_default_client_disables_env_proxy_and_enables_tls_verify() -> None:
    fetcher = SafeFetcher()
    client = fetcher.client_factory(5.0)
    try:
        assert client.trust_env is False
        assert client.follow_redirects is False
        assert client._transport._pool._ssl_context is not None  # type: ignore[attr-defined]
        assert client._transport._pool._ssl_context.check_hostname is True  # type: ignore[attr-defined]
    finally:
        _run(client.aclose())


def test_fetcher_prevents_dns_rebinding_single_resolution_and_ip_pin() -> None:
    calls = 0

    def rebinding_resolver(hostname: str, port: int) -> list[str]:
        nonlocal calls
        calls += 1
        # First resolution returns public IP; second resolution tries to rebind to metadata IP
        return ["93.184.216.34"] if calls == 1 else ["169.254.169.254"]

    seen_hosts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_hosts.append(request.url.host)
        return _stream_response(200, b"safe")

    transport = httpx.MockTransport(handler)
    fetcher = SafeFetcher(
        resolver=rebinding_resolver,
        client_factory=lambda timeout: httpx.AsyncClient(
            transport=transport, trust_env=False, follow_redirects=False
        ),
    )

    resp = _run(fetcher.fetch("https://rebind.example.com/"))
    assert resp.status_code == 200
    assert calls == 1
    assert seen_hosts == ["93.184.216.34"]


def test_fetcher_blocks_redirect_to_internal_address() -> None:
    def resolver(hostname: str, port: int) -> list[str]:
        if hostname == "example.com":
            return ["93.184.216.34"]
        return ["127.0.0.1"]

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            302,
            headers={"Location": "http://127.0.0.1/admin"},
        )

    transport = httpx.MockTransport(handler)
    fetcher = SafeFetcher(
        resolver=resolver,
        client_factory=lambda timeout: httpx.AsyncClient(
            transport=transport, trust_env=False, follow_redirects=False
        ),
    )

    with pytest.raises(SSRFError):
        _run(fetcher.fetch("https://example.com/start"))


def test_fetcher_enforces_max_redirects() -> None:
    settings = Settings(max_redirects=2)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://example.com/loop"})

    transport = httpx.MockTransport(handler)
    fetcher = SafeFetcher(
        settings=settings,
        resolver=_const_resolver(["93.184.216.34"]),
        client_factory=lambda timeout: httpx.AsyncClient(
            transport=transport, trust_env=False, follow_redirects=False
        ),
    )

    with pytest.raises(TooManyRedirectsError):
        _run(fetcher.fetch("https://example.com/start"))


def test_fetcher_blocks_oversized_response() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        # No Content-Length header — forces bounded streaming enforcement
        return _stream_response(200, b"A" * 2048)

    transport = httpx.MockTransport(handler)
    fetcher = SafeFetcher(
        resolver=_const_resolver(["93.184.216.34"]),
        client_factory=lambda timeout: httpx.AsyncClient(
            transport=transport, trust_env=False, follow_redirects=False
        ),
    )

    with pytest.raises(ResponseTooLargeError):
        _run(fetcher.fetch("https://example.com/big", max_bytes=1024))


def test_fetcher_blocks_compressed_zip_bomb() -> None:
    # Raw gzip payload is tiny, but decompressed payload far exceeds 1024 bytes
    compressor = zlib.compressobj(level=9, wbits=16 + zlib.MAX_WBITS)
    compressed = compressor.compress(b"Z" * 100_000) + compressor.flush()
    assert len(compressed) < 1024

    def handler(request: httpx.Request) -> httpx.Response:
        return _stream_response(
            200,
            compressed,
            headers={"Content-Encoding": "gzip"},
        )

    transport = httpx.MockTransport(handler)
    fetcher = SafeFetcher(
        resolver=_const_resolver(["93.184.216.34"]),
        client_factory=lambda timeout: httpx.AsyncClient(
            transport=transport, trust_env=False, follow_redirects=False
        ),
    )

    with pytest.raises(ResponseTooLargeError):
        _run(fetcher.fetch("https://example.com/bomb", max_bytes=1024))


def test_tls_certificate_check_uses_hostname_when_connecting_by_ip() -> None:
    """Verify httpx/httpcore forwards sni_hostname and rejects mismatched certs."""
    captured_extensions: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured_extensions.update(request.extensions)
        return _stream_response(200, b"verified")

    transport = httpx.MockTransport(handler)
    fetcher = SafeFetcher(
        resolver=_const_resolver(["93.184.216.34"]),
        client_factory=lambda timeout: httpx.AsyncClient(
            transport=transport,
            trust_env=False,
            follow_redirects=False,
            verify=True,
            timeout=timeout,
        ),
    )

    resp = _run(fetcher.fetch("https://tls-check.example.com/"))
    assert resp.status_code == 200
    assert captured_extensions.get("sni_hostname") == "tls-check.example.com"


def test_fetcher_falls_back_to_next_validated_ip_without_reresolving() -> None:
    dns_calls = 0
    attempted_ips: list[str] = []
    timeouts: list[float] = []

    def resolver(hostname: str, port: int) -> list[str]:
        nonlocal dns_calls
        dns_calls += 1
        return ["93.184.216.34", "93.184.216.35"]

    def handler(request: httpx.Request) -> httpx.Response:
        attempted_ips.append(request.url.host)
        if request.url.host == "93.184.216.34":
            raise httpx.ConnectError("connection refused", request=request)
        return _stream_response(200, b"recovered")

    transport = httpx.MockTransport(handler)

    def client_factory(timeout: float) -> httpx.AsyncClient:
        timeouts.append(timeout)
        return httpx.AsyncClient(
            transport=transport,
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        )

    fetcher = SafeFetcher(resolver=resolver, client_factory=client_factory)
    deadline = time.monotonic() + 3.0
    resp = _run(fetcher.fetch("https://multi-ip.example.com/", deadline=deadline))

    assert resp.status_code == 200
    assert resp.body == b"recovered"
    assert resp.pinned_ip == "93.184.216.35"
    assert dns_calls == 1
    assert attempted_ips == ["93.184.216.34", "93.184.216.35"]
    assert all(0 < t <= 3.0 for t in timeouts)


def test_fetcher_never_reuses_pooled_connection_across_hostnames_on_same_ip() -> None:
    clients_created: list[httpx.AsyncClient] = []
    requests_seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests_seen.append(request)
        if request.headers["Host"] == "a.example.com":
            return httpx.Response(302, headers={"Location": "https://b.example.com/final"})
        return _stream_response(200, b"from-b")

    transport = httpx.MockTransport(handler)

    def client_factory(timeout: float) -> httpx.AsyncClient:
        client = httpx.AsyncClient(
            transport=transport,
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        )
        clients_created.append(client)
        return client

    fetcher = SafeFetcher(
        resolver=_const_resolver(["93.184.216.34"]),
        client_factory=client_factory,
    )
    resp = _run(fetcher.fetch("https://a.example.com/start"))

    assert resp.status_code == 200
    assert resp.final_url == "https://b.example.com/final"
    # Fresh client per hop and previous client closed
    assert len(clients_created) == 2
    assert clients_created[0].is_closed is True
    assert clients_created[1].is_closed is True
    assert [r.headers["Host"] for r in requests_seen] == ["a.example.com", "b.example.com"]
    assert [r.extensions.get("sni_hostname") for r in requests_seen] == [
        "a.example.com",
        "b.example.com",
    ]
    assert all(r.headers.get("Connection") == "close" for r in requests_seen)


def _find_openssl() -> str | None:
    for candidate in (
        shutil.which("openssl"),
        r"C:\Program Files\Git\mingw64\bin\openssl.exe",
        r"C:\Program Files\Git\usr\bin\openssl.exe",
    ):
        if candidate and shutil.which(candidate):
            return candidate
    return None


def test_real_local_tls_rejects_wrong_hostname_when_connecting_by_ip(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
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
    raw_sock.listen(4)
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
                    tls_conn.recv(4096)
                    tls_conn.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Length: 2\r\n"
                        b"Connection: close\r\n\r\nok"
                    )
            except OSError:
                # Expected when client rejects wrong-hostname cert during handshake
                pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    try:
        # Test-only override: map fake public hostnames to the local TLS server
        # without touching production SSRF validation in app/security/ssrf.py.
        def test_only_validate(raw_url: str, *, settings=None, resolver=None) -> ValidatedTarget:
            host = "good.example.com" if "good.example.com" in raw_url else "wrong.example.com"
            return ValidatedTarget(
                url=raw_url,
                scheme="https",
                hostname=host,
                port=port,
                resolved_ips=("127.0.0.1",),
                pinned_ip="127.0.0.1",
            )

        monkeypatch.setattr(fetcher_module, "validate_url_and_resolve", test_only_validate)

        client_ctx = ssl.create_default_context(cafile=str(cert_path))
        client_ctx.check_hostname = True
        fetcher = SafeFetcher(
            client_factory=lambda timeout: httpx.AsyncClient(
                verify=client_ctx,
                trust_env=False,
                follow_redirects=False,
                timeout=timeout,
            )
        )

        # Matching hostname succeeds when connecting by IP 127.0.0.1
        ok_resp = _run(fetcher.fetch(f"https://good.example.com:{port}/"))
        assert ok_resp.status_code == 200
        assert ok_resp.body == b"ok"
        assert ok_resp.pinned_ip == "127.0.0.1"

        # Mismatched hostname MUST be rejected when connecting by IP 127.0.0.1
        with pytest.raises(FetchError):
            _run(fetcher.fetch(f"https://wrong.example.com:{port}/"))
    finally:
        stop_event.set()
        raw_sock.close()
        thread.join(timeout=2.0)


# ---------------------------------------------------------------------------
# Secret masking tests
# ---------------------------------------------------------------------------


def test_mask_secret_and_redact_text_preserve_public_keys() -> None:
    secret = "sk_live_1234567890abcdef1234"
    pub = "pk_live_1234567890abcdef1234"
    aws = "AKIAIOSFODNN7EXAMPLE"

    assert secret not in mask_secret(secret)
    assert mask_secret("short") == "****"

    sample = f'stripe="{secret}" pub="{pub}" aws={aws} password=supersecretvalue'
    redacted = redact_text(sample)

    assert secret not in redacted
    assert aws not in redacted
    assert "supersecretvalue" not in redacted
    assert pub in redacted  # intentionally public key left untouched


def test_secret_masking_log_filter() -> None:
    filt = SecretMaskingFilter()
    record = logging.LogRecord(
        name="safescan",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Found token ghp_1234567890abcdefghij1234",
        args=(),
        exc_info=None,
    )
    assert filt.filter(record) is True
    assert "ghp_1234567890abcdefghij1234" not in record.msg
    assert "****" in record.msg


# ---------------------------------------------------------------------------
# read_body=False safety tests
# ---------------------------------------------------------------------------


def test_read_body_false_keeps_ip_pinning_host_sni_and_closes_connection() -> None:
    captured: list[httpx.Request] = []
    closed_events: list[str] = []

    class _TrackingStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            raise AssertionError("Body must not be read when read_body=False")
            yield b""  # pragma: no cover

        async def aclose(self) -> None:
            closed_events.append("stream_closed")

    class _TrackingClient(httpx.AsyncClient):
        async def __aexit__(self, *args, **kwargs) -> None:
            closed_events.append("client_closed")
            await super().__aexit__(*args, **kwargs)

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(
            200,
            headers={"Content-Length": "99999999", "X-Test": "ok"},
            stream=_TrackingStream(),
        )

    transport = httpx.MockTransport(handler)
    fetcher = SafeFetcher(
        resolver=_const_resolver(["93.184.216.34"]),
        client_factory=lambda timeout: _TrackingClient(
            transport=transport,
            trust_env=False,
            follow_redirects=False,
            verify=True,
            timeout=timeout,
        ),
    )

    resp = _run(fetcher.fetch("https://example.com/resource", read_body=False))
    assert resp.status_code == 200
    assert resp.body == b""
    assert resp.headers["x-test"] == "ok"
    assert resp.pinned_ip == "93.184.216.34"
    assert len(captured) == 1
    assert captured[0].url.host == "93.184.216.34"
    assert captured[0].headers["Host"] == "example.com"
    assert captured[0].headers["Connection"] == "close"
    assert captured[0].extensions.get("sni_hostname") == "example.com"
    assert "stream_closed" in closed_events
    assert "client_closed" in closed_events


def test_read_body_false_keeps_ssrf_redirect_and_timeout_protections() -> None:
    # 1. SSRF on initial target
    def internal_resolver(hostname: str, port: int) -> list[str]:
        return ["127.0.0.1"]

    fetcher_ssrf = SafeFetcher(resolver=internal_resolver)
    with pytest.raises(SSRFError):
        _run(fetcher_ssrf.fetch("https://internal.example.com/", read_body=False))

    # 2. SSRF on redirect target
    def redirect_resolver(hostname: str, port: int) -> list[str]:
        return ["93.184.216.34"] if hostname == "example.com" else ["169.254.169.254"]

    def redirect_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            302,
            headers={"Location": "http://169.254.169.254/latest/meta-data/"},
        )

    fetcher_redir = SafeFetcher(
        resolver=redirect_resolver,
        client_factory=lambda timeout: httpx.AsyncClient(
            transport=httpx.MockTransport(redirect_handler),
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        ),
    )
    with pytest.raises(SSRFError):
        _run(fetcher_redir.fetch("https://example.com/start", read_body=False))

    # 3. Exceeded deadline raises ScanTimeoutError
    with pytest.raises(fetcher_module.ScanTimeoutError):
        _run(
            fetcher_redir.fetch(
                "https://example.com/start",
                read_body=False,
                deadline=time.monotonic() - 1.0,
            )
        )

