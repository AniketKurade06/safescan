"""HTTPS & TLS hygiene scanner (strictly pinned to validated IPs, zero extra DNS)."""

from __future__ import annotations

import socket
import ssl
import time

import certifi
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from app.config import DEFAULT_SETTINGS, Settings
from app.schemas import Finding
from app.scoring import DEDUCTIONS
from app.security.fetcher import FetchError, SafeFetcher, ScanTimeoutError
from app.security.ssrf import SSRFError, ValidatedTarget

_OWASP_CRYPTO = "OWASP A02:2021 - Cryptographic Failures"

ProbeStatus = Literal["passed", "failed", "not_tested"]


@dataclass(frozen=True)
class CertProbeResult:
    """Outcome of a certificate validity handshake against a pinned IP."""

    status: ProbeStatus
    evidence: str
    protocol: str | None = None


@dataclass(frozen=True)
class LegacyTlsResult:
    """Outcome of probing a single legacy TLS version (1.0 or 1.1)."""

    version: str
    status: ProbeStatus  # "passed" = rejected by server, "failed" = accepted, "not_tested" = unavailable/error
    evidence: str


CertProbeFn = Callable[[ValidatedTarget, float], CertProbeResult]
LegacyProbeFn = Callable[[ValidatedTarget, ssl.TLSVersion, str, float], LegacyTlsResult]


def _remaining_timeout(deadline: float | None, default_timeout: float) -> float | None:
    if deadline is None:
        return default_timeout
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return None
    return min(default_timeout, remaining)


def _open_tcp_to_ip(ip: str, port: int, timeout: float) -> socket.socket:
    """Open a TCP socket directly to a numeric IP literal (no DNS resolution)."""
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
        return sock
    except Exception:
        sock.close()
        raise


def default_cert_probe(
    target: ValidatedTarget,
    timeout: float,
    *,
    cafile: str | None = None,
    port: int = 443,
) -> CertProbeResult:
    """Verify TLS certificate validity, expiry, trust, and hostname on validated IPs."""
    resolved_cafile = cafile if cafile is not None else certifi.where()
    ctx = ssl.create_default_context(cafile=resolved_cafile)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED

    last_conn_err: Exception | None = None
    for ip in target.resolved_ips:
        try:
            with _open_tcp_to_ip(ip, port, timeout) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=target.hostname) as tls_sock:
                    cert = tls_sock.getpeercert() or {}
                    proto = tls_sock.version() or "TLS"
                    not_after = cert.get("notAfter", "unknown")
                    return CertProbeResult(
                        status="passed",
                        protocol=proto,
                        evidence=f"Valid certificate verified for {target.hostname} ({proto}, expires {not_after})",
                    )
        except ssl.SSLCertVerificationError as exc:
            reason = getattr(exc, "verify_message", None) or str(exc)
            return CertProbeResult(
                status="failed",
                evidence=f"Certificate validation failed for {target.hostname}: {reason}",
            )
        except ssl.SSLError as exc:
            msg = str(exc)
            lowered = msg.lower()
            if any(
                token in lowered
                for token in (
                    "certificate",
                    "cert ",
                    "self-signed",
                    "expired",
                    "hostname",
                    "verify failed",
                    "wrong version number",
                )
            ):
                return CertProbeResult(
                    status="failed",
                    evidence=f"TLS validation failed for {target.hostname}: {msg}",
                )
            last_conn_err = exc
        except (TimeoutError, socket.timeout, OSError) as exc:
            last_conn_err = exc
            continue

    return CertProbeResult(
        status="not_tested",
        evidence=f"Could not complete TLS handshake to {target.hostname}: {last_conn_err}",
    )


def default_legacy_tls_probe(
    target: ValidatedTarget,
    version: ssl.TLSVersion,
    label: str,
    timeout: float,
    *,
    port: int = 443,
) -> LegacyTlsResult:
    """Probe whether the target accepts a specific legacy TLS version (1.0 or 1.1).

    Marks 'not_tested' if the local OpenSSL build cannot offer the version or on
    timeout/connection error.
    """
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = version
        ctx.maximum_version = version
        # Lower OpenSSL security level so legacy TLS can be offered if compiled in
        try:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        except ssl.SSLError:
            pass
    except (ValueError, NotImplementedError, ssl.SSLError) as exc:
        return LegacyTlsResult(
            version=label,
            status="not_tested",
            evidence=f"{label}: local OpenSSL cannot offer protocol ({exc})",
        )

    last_conn_err: Exception | None = None
    for ip in target.resolved_ips:
        try:
            with _open_tcp_to_ip(ip, port, timeout) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=target.hostname) as tls_sock:
                    negotiated = tls_sock.version() or label
                    return LegacyTlsResult(
                        version=label,
                        status="failed",
                        evidence=f"{label}: accepted by server (negotiated {negotiated})",
                    )
        except ssl.SSLError as exc:
            msg = str(exc).lower()
            if any(
                token in msg
                for token in (
                    "no protocols available",
                    "unsupported protocol",
                    "bad protocol version",
                    "unknown protocol",
                    "legacy",
                )
            ) and "alert" not in msg:
                return LegacyTlsResult(
                    version=label,
                    status="not_tested",
                    evidence=f"{label}: local OpenSSL cannot offer protocol ({exc})",
                )
            if any(
                token in msg
                for token in (
                    "alert protocol version",
                    "protocol version",
                    "handshake failure",
                    "tlsv1 alert",
                    "wrong version number",
                    "no ciphers available",
                )
            ):
                return LegacyTlsResult(
                    version=label,
                    status="passed",
                    evidence=f"{label}: rejected by server",
                )
            last_conn_err = exc
        except (TimeoutError, socket.timeout, OSError) as exc:
            last_conn_err = exc
            continue

    return LegacyTlsResult(
        version=label,
        status="not_tested",
        evidence=f"{label}: could not complete probe ({last_conn_err})",
    )


def _pinned_resolver_for(target: ValidatedTarget):
    """Return a resolver that only ever returns the already-validated IPs."""
    ips = list(target.resolved_ips)

    def _resolve(hostname: str, port: int) -> list[str]:
        return list(ips)

    return _resolve


async def _check_http_redirect(
    target: ValidatedTarget,
    *,
    fetcher: SafeFetcher | None,
    settings: Settings,
    deadline: float | None,
) -> Finding:
    """Check that http://<hostname>/ redirects to https:// using validated IPs."""
    http_url = f"http://{target.hostname}/"
    active_fetcher = fetcher or SafeFetcher(
        settings=settings,
        resolver=_pinned_resolver_for(target),
    )

    try:
        resp = await active_fetcher.fetch(
            http_url,
            max_bytes=min(settings.max_exposure_bytes, 16 * 1024),
            follow_redirects=True,
            deadline=deadline,
        )
    except SSRFError as exc:
        return Finding(
            check_id="tls.no_http_redirect",
            title="HTTP redirect check",
            status="not_tested",
            evidence=f"HTTP redirect check blocked: {exc}",
            owasp_ref=_OWASP_CRYPTO,
        )
    except (ScanTimeoutError, FetchError) as exc:
        return Finding(
            check_id="tls.no_http_redirect",
            title="HTTP redirect check",
            status="not_tested",
            evidence=f"Could not connect over HTTP to verify redirect: {exc}",
            owasp_ref=_OWASP_CRYPTO,
        )

    if resp.final_url.lower().startswith("https://"):
        return Finding(
            check_id="tls.http_redirect_passed",
            title="HTTP redirects to HTTPS",
            status="passed",
            evidence=f"{http_url} upgraded to {resp.final_url}",
            owasp_ref=_OWASP_CRYPTO,
        )

    return Finding(
        check_id="tls.no_http_redirect",
        title="HTTP does not redirect to HTTPS",
        status="failed",
        deduction=DEDUCTIONS["tls.no_http_redirect"],
        evidence=f"{http_url} stayed on {resp.final_url} (HTTP {resp.status_code})",
        owasp_ref=_OWASP_CRYPTO,
    )


async def scan_tls(
    target: ValidatedTarget,
    *,
    settings: Settings = DEFAULT_SETTINGS,
    fetcher: SafeFetcher | None = None,
    deadline: float | None = None,
    cert_probe: CertProbeFn | None = None,
    legacy_probe: LegacyProbeFn | None = None,
) -> list[Finding]:
    """Run HTTPS certificate, HTTP->HTTPS redirect, and TLS 1.0/1.1 probes."""
    findings: list[Finding] = []
    run_cert = cert_probe or default_cert_probe
    run_legacy = legacy_probe or default_legacy_tls_probe

    # 1. Valid HTTPS certificate check (expired / self-signed / wrong-domain fail; timeout = not_tested)
    timeout = _remaining_timeout(deadline, settings.request_timeout_seconds)
    if timeout is None:
        cert_result = CertProbeResult(
            status="not_tested",
            evidence="Scan deadline exceeded before TLS certificate check",
        )
    else:
        cert_result = run_cert(target, timeout)

    if cert_result.status == "passed":
        findings.append(
            Finding(
                check_id="tls.valid_https",
                title="Valid HTTPS certificate",
                status="passed",
                evidence=cert_result.evidence,
                owasp_ref=_OWASP_CRYPTO,
            )
        )
    elif cert_result.status == "failed":
        findings.append(
            Finding(
                check_id="tls.invalid_https",
                title="No valid HTTPS",
                status="failed",
                deduction=DEDUCTIONS["tls.invalid_https"],
                evidence=cert_result.evidence,
                owasp_ref=_OWASP_CRYPTO,
            )
        )
    else:
        findings.append(
            Finding(
                check_id="tls.invalid_https",
                title="HTTPS certificate check",
                status="not_tested",
                evidence=cert_result.evidence,
                owasp_ref=_OWASP_CRYPTO,
            )
        )

    # 2. HTTP -> HTTPS redirect check (always tested, even when user enters https://)
    findings.append(
        await _check_http_redirect(
            target,
            fetcher=fetcher,
            settings=settings,
            deadline=deadline,
        )
    )

    # 3. Separate TLS 1.0 and TLS 1.1 probes
    legacy_results: list[LegacyTlsResult] = []
    for version, label in (
        (ssl.TLSVersion.TLSv1, "TLS 1.0"),
        (ssl.TLSVersion.TLSv1_1, "TLS 1.1"),
    ):
        timeout = _remaining_timeout(deadline, settings.request_timeout_seconds)
        if timeout is None:
            legacy_results.append(
                LegacyTlsResult(
                    version=label,
                    status="not_tested",
                    evidence=f"{label}: scan deadline exceeded before probe",
                )
            )
        else:
            legacy_results.append(run_legacy(target, version, label, timeout))

    accepted = [r for r in legacy_results if r.status == "failed"]
    untested = [r for r in legacy_results if r.status == "not_tested"]
    combined_evidence = "; ".join(r.evidence for r in legacy_results)

    if accepted:
        findings.append(
            Finding(
                check_id="tls.legacy_tls",
                title="TLS 1.0 or 1.1 accepted",
                status="failed",
                deduction=DEDUCTIONS["tls.legacy_tls"],
                evidence=combined_evidence,
                owasp_ref=_OWASP_CRYPTO,
            )
        )
    elif untested:
        findings.append(
            Finding(
                check_id="tls.legacy_tls",
                title="TLS 1.0/1.1 probe",
                status="not_tested",
                evidence=combined_evidence,
                owasp_ref=_OWASP_CRYPTO,
            )
        )
    else:
        findings.append(
            Finding(
                check_id="tls.legacy_tls_rejected",
                title="TLS 1.0 and 1.1 rejected",
                status="passed",
                evidence=combined_evidence,
                owasp_ref=_OWASP_CRYPTO,
            )
        )

    return findings
