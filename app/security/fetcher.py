"""SSRF-safe HTTP fetcher with IP pinning, SNI preservation, and size/zip-bomb limits."""

from __future__ import annotations

import asyncio
import ssl
import time
import zlib
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import httpx

from app.config import DEFAULT_SETTINGS, Settings
from app.security.ssrf import DnsResolver, SSRFError, ValidatedTarget, validate_url_and_resolve

_REDIRECT_STATUSES = {301, 302, 303, 307, 308}


class FetchError(Exception):
    """Base error for safe outbound fetch failures."""


class ResponseTooLargeError(FetchError):
    """Raised when a raw or decompressed response exceeds max_bytes."""


class TooManyRedirectsError(FetchError):
    """Raised when redirects exceed the configured limit."""


class ScanTimeoutError(FetchError):
    """Raised when a request exceeds the per-request or total scan deadline."""


class CertificateValidationError(FetchError):
    """Raised when a TLS certificate is expired, self-signed, or wrong-hostname."""


def _is_cert_validation_error(exc: BaseException) -> bool:
    """Inspect an exception chain to identify TLS certificate validation failures."""
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, ssl.SSLCertVerificationError):
            return True
        if isinstance(cur, ssl.SSLError):
            msg = str(cur).lower()
            if any(
                token in msg
                for token in (
                    "certificate",
                    "cert ",
                    "self-signed",
                    "expired",
                    "hostname",
                    "verify failed",
                )
            ):
                return True
        cur = cur.__cause__ or cur.__context__
    return False


@dataclass
class SafeResponse:
    """Result of a completed safe HTTP fetch."""

    initial_url: str
    final_url: str
    status_code: int
    headers: dict[str, str]
    raw_headers: list[tuple[str, str]]
    body: bytes
    redirect_chain: list[str] = field(default_factory=list)
    redirect_headers: list[tuple[str, list[tuple[str, str]]]] = field(default_factory=list)
    pinned_ip: str = ""
    content_encoding: str = ""


def _build_pinned_url(target: ValidatedTarget, pinned_ip: str | None = None) -> str:
    """Build a URL targeting the validated IP literal while keeping path & query."""
    parsed = urlsplit(target.url)
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    ip = pinned_ip if pinned_ip is not None else target.pinned_ip
    host = f"[{ip}]" if ":" in ip else ip
    return f"{target.scheme}://{host}:{target.port}{path}{query}"


def _build_host_header(target: ValidatedTarget) -> str:
    """Build the Host header preserving IPv6 brackets when applicable."""
    if ":" in target.hostname:
        return f"[{target.hostname}]"
    return target.hostname


def _create_decompressor(encoding: str) -> zlib._Decompress | None:
    enc = encoding.strip().lower()
    if enc in ("", "identity"):
        return None
    if enc in ("gzip", "x-gzip"):
        return zlib.decompressobj(16 + zlib.MAX_WBITS)
    if enc == "deflate":
        return zlib.decompressobj()
    return None


async def _read_bounded_body(
    chunks: AsyncIterator[bytes],
    *,
    content_encoding: str,
    max_bytes: int,
) -> bytes:
    """Stream response bytes enforcing max_bytes on both raw and decompressed output."""
    decompressor = _create_decompressor(content_encoding)
    raw_total = 0
    out_chunks: list[bytes] = []
    out_total = 0
    tried_raw_deflate = False

    async for chunk in chunks:
        if not chunk:
            continue
        raw_total += len(chunk)
        if raw_total > max_bytes:
            raise ResponseTooLargeError(
                f"Response exceeded raw byte limit of {max_bytes} bytes"
            )

        if decompressor is None:
            out_total += len(chunk)
            if out_total > max_bytes:
                raise ResponseTooLargeError(
                    f"Response exceeded byte limit of {max_bytes} bytes"
                )
            out_chunks.append(chunk)
            continue

        remaining = max_bytes - out_total
        try:
            decoded = decompressor.decompress(chunk, max_length=remaining + 1)
        except zlib.error as exc:
            if content_encoding.strip().lower() == "deflate" and not tried_raw_deflate:
                tried_raw_deflate = True
                decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
                decoded = decompressor.decompress(chunk, max_length=remaining + 1)
            else:
                raise FetchError(f"Invalid compressed response body: {exc}") from exc

        out_total += len(decoded)
        if out_total > max_bytes or decompressor.unconsumed_tail:
            raise ResponseTooLargeError(
                f"Decompressed response exceeded limit of {max_bytes} bytes"
            )
        out_chunks.append(decoded)

    if decompressor is not None:
        tail = decompressor.flush()
        out_total += len(tail)
        if out_total > max_bytes:
            raise ResponseTooLargeError(
                f"Decompressed response exceeded limit of {max_bytes} bytes"
            )
        if tail:
            out_chunks.append(tail)

    return b"".join(out_chunks)


ClientFactory = Callable[[float], httpx.AsyncClient]


def _default_client_factory(timeout_seconds: float) -> httpx.AsyncClient:
    """Create an httpx client that ignores env proxies and disables auto-redirects."""
    return httpx.AsyncClient(
        trust_env=False,
        follow_redirects=False,
        verify=True,
        timeout=httpx.Timeout(timeout_seconds),
    )


class SafeFetcher:
    """Fetches URLs safely with SSRF checks, IP pinning, SNI, and bounded reads."""

    def __init__(
        self,
        settings: Settings = DEFAULT_SETTINGS,
        resolver: DnsResolver | None = None,
        client_factory: ClientFactory | None = None,
    ) -> None:
        self.settings = settings
        self.resolver = resolver
        self.client_factory = client_factory or _default_client_factory

    def _compute_timeout(self, deadline: float | None) -> float:
        per_req = self.settings.request_timeout_seconds
        if deadline is None:
            return per_req
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ScanTimeoutError("Total scan timeout exceeded")
        return min(per_req, remaining)

    async def fetch(
        self,
        raw_url: str,
        *,
        headers: dict[str, str] | None = None,
        max_bytes: int | None = None,
        follow_redirects: bool = True,
        read_body: bool = True,
        deadline: float | None = None,
    ) -> SafeResponse:
        """Fetch raw_url safely, validating every redirect hop against SSRF rules."""
        limit = max_bytes if max_bytes is not None else self.settings.max_html_bytes
        current_url = raw_url
        redirect_chain: list[str] = []
        redirect_headers: list[tuple[str, list[tuple[str, str]]]] = []
        hops = 0

        while True:
            target = validate_url_and_resolve(
                current_url,
                settings=self.settings,
                resolver=self.resolver,
            )

            req_headers = {
                "User-Agent": "SafeScan/1.0 (+passive-security-check)",
                "Accept-Encoding": "gzip, deflate, identity",
                # Prevent pooled connection reuse across hostnames sharing an IP
                "Connection": "close",
            }
            if headers:
                req_headers.update(headers)
            # Always force Host to the validated hostname (never the raw pinned IP)
            req_headers["Host"] = _build_host_header(target)

            extensions: dict[str, object] = {}
            if target.scheme == "https":
                # Ensures TLS SNI and certificate hostname verification use hostname
                extensions["sni_hostname"] = target.hostname

            redirect_next: str | None = None
            last_error: Exception | None = None

            # Try each validated IP without re-resolving DNS, within the same deadline
            for ip in target.resolved_ips:
                timeout = self._compute_timeout(deadline)
                pinned_url = _build_pinned_url(target, ip)

                try:
                    # Fresh client per hop/attempt prevents cross-hostname pool reuse
                    async with self.client_factory(timeout) as client:
                        async with client.stream(
                            "GET",
                            pinned_url,
                            headers=req_headers,
                            extensions=extensions,
                        ) as resp:
                            raw_headers = [
                                (k.decode("latin-1").lower(), v.decode("latin-1"))
                                for k, v in resp.headers.raw
                            ]
                            header_map = {k: v for k, v in raw_headers}

                            if (
                                follow_redirects
                                and resp.status_code in _REDIRECT_STATUSES
                                and "location" in header_map
                            ):
                                hops += 1
                                if hops > self.settings.max_redirects:
                                    raise TooManyRedirectsError(
                                        f"Exceeded maximum redirects ({self.settings.max_redirects})"
                                    )
                                redirect_chain.append(target.url)
                                redirect_headers.append((target.url, raw_headers))
                                redirect_next = urljoin(target.url, header_map["location"])
                                break

                            encoding = header_map.get("content-encoding", "")
                            if read_body:
                                content_length = header_map.get("content-length")
                                if content_length is not None:
                                    try:
                                        if int(content_length) > limit:
                                            raise ResponseTooLargeError(
                                                f"Content-Length ({content_length}) exceeds limit of {limit} bytes"
                                            )
                                    except ValueError:
                                        pass
                                body = await _read_bounded_body(
                                    resp.aiter_raw(),
                                    content_encoding=encoding,
                                    max_bytes=limit,
                                )
                            else:
                                body = b""
                            return SafeResponse(
                                initial_url=redirect_chain[0] if redirect_chain else target.url,
                                final_url=target.url,
                                status_code=resp.status_code,
                                headers=header_map,
                                raw_headers=raw_headers,
                                body=body,
                                redirect_chain=redirect_chain,
                                redirect_headers=redirect_headers,
                                pinned_ip=ip,
                                content_encoding=encoding,
                            )
                except (SSRFError, ResponseTooLargeError, TooManyRedirectsError, ScanTimeoutError):
                    raise
                except (httpx.ConnectError, httpx.NetworkError, httpx.ConnectTimeout) as exc:
                    if _is_cert_validation_error(exc):
                        raise CertificateValidationError(
                            f"TLS certificate validation failed: {exc}"
                        ) from exc
                    last_error = exc
                    continue
                except (httpx.TimeoutException, asyncio.TimeoutError) as exc:
                    raise ScanTimeoutError(f"Request timed out: {exc}") from exc
                except httpx.HTTPError as exc:
                    raise FetchError(f"HTTP request failed: {exc}") from exc

            if redirect_next is not None:
                current_url = redirect_next
                continue

            if isinstance(last_error, httpx.ConnectTimeout):
                raise ScanTimeoutError(f"Request timed out: {last_error}") from last_error
            raise FetchError(f"HTTP request failed: {last_error}") from last_error

    async def probe_redirects(
        self,
        raw_url: str,
        *,
        stop_on_https: bool = True,
        deadline: float | None = None,
    ) -> tuple[str, int, list[str]]:
        """Follow redirects reading ONLY status code and Location header (never body).

        Validates every hop with SSRF checks and pins to validated IPs.
        Returns (final_url, status_code, redirect_chain).
        """
        current_url = raw_url
        redirect_chain: list[str] = []
        hops = 0

        while True:
            target = validate_url_and_resolve(
                current_url,
                settings=self.settings,
                resolver=self.resolver,
            )
            req_headers = {
                "User-Agent": "SafeScan/1.0 (+passive-security-check)",
                "Connection": "close",
                "Host": _build_host_header(target),
            }
            extensions: dict[str, object] = {}
            if target.scheme == "https":
                extensions["sni_hostname"] = target.hostname

            redirect_next: str | None = None
            last_error: Exception | None = None

            for ip in target.resolved_ips:
                timeout = self._compute_timeout(deadline)
                pinned_url = _build_pinned_url(target, ip)
                try:
                    async with self.client_factory(timeout) as client:
                        async with client.stream(
                            "GET",
                            pinned_url,
                            headers=req_headers,
                            extensions=extensions,
                        ) as resp:
                            status_code = resp.status_code
                            location = resp.headers.get("location")
                            if status_code in _REDIRECT_STATUSES and location:
                                hops += 1
                                if hops > self.settings.max_redirects:
                                    raise TooManyRedirectsError(
                                        f"Exceeded maximum redirects ({self.settings.max_redirects})"
                                    )
                                redirect_chain.append(target.url)
                                next_url = urljoin(target.url, location)
                                # Validate the redirect target immediately via SSRF check
                                next_target = validate_url_and_resolve(
                                    next_url,
                                    settings=self.settings,
                                    resolver=self.resolver,
                                )
                                if stop_on_https and next_target.scheme == "https":
                                    return next_target.url, status_code, redirect_chain
                                redirect_next = next_target.url
                                break
                            # Do NOT read body — return immediately with status only
                            return target.url, status_code, redirect_chain
                except (SSRFError, TooManyRedirectsError, ScanTimeoutError):
                    raise
                except (httpx.ConnectError, httpx.NetworkError, httpx.ConnectTimeout) as exc:
                    if _is_cert_validation_error(exc):
                        raise CertificateValidationError(
                            f"TLS certificate validation failed: {exc}"
                        ) from exc
                    last_error = exc
                    continue
                except (httpx.TimeoutException, asyncio.TimeoutError) as exc:
                    raise ScanTimeoutError(f"Request timed out: {exc}") from exc
                except httpx.HTTPError as exc:
                    raise FetchError(f"HTTP request failed: {exc}") from exc

            if redirect_next is not None:
                current_url = redirect_next
                continue

            if isinstance(last_error, httpx.ConnectTimeout):
                raise ScanTimeoutError(f"Request timed out: {last_error}") from last_error
            raise FetchError(f"HTTP request failed: {last_error}") from last_error
