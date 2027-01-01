"""Tests for URL sanitization, redirect reporting, and app.cli."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest

from app import cli
from app.orchestrator import run_scan
from app.scanners.tls import CertProbeResult, LegacyTlsResult
from app.schemas import CategoryResult, Finding, ScanResponse
from app.security import SSRFError, SafeFetcher
from app.security.masking import sanitize_url


class _RawStream(httpx.AsyncByteStream):
    def __init__(self, data: bytes) -> None:
        self._data = data

    async def __aiter__(self):
        yield self._data


def _sample_response(
    *,
    score: float | None = 8.5,
    redirected: bool = False,
    entered_url: str = "https://example.com/",
    final_url: str = "https://example.com/",
) -> ScanResponse:
    rating = "Not rated" if score is None else ("Strong" if score >= 8.5 else "Moderate")
    return ScanResponse(
        target=final_url,
        entered_url=entered_url,
        final_url=final_url,
        redirected=redirected,
        scanned_at=datetime(2027, 1, 1, 0, 0, tzinfo=timezone.utc),
        overall_score=score,
        rating=rating,
        incomplete=score is None,
        categories={
            "headers": CategoryResult(
                score=2.4,
                max=2.5,
                is_low=False,
                issues=["Permissions-Policy missing"],
                findings=[
                    Finding(
                        check_id="headers.permissions_policy_missing",
                        title="Permissions-Policy missing",
                        status="failed",
                        deduction=0.1,
                        evidence="Permissions-Policy header not present",
                    )
                ],
            ),
            "tls": CategoryResult(score=2.0, max=2.0, is_low=False),
            "cookies": CategoryResult(
                score=1.0,
                max=1.5,
                is_low=False,
                issues=["Cookie lacks HttpOnly flag"],
                findings=[
                    Finding(
                        check_id="cookies.missing_httponly",
                        title="Cookie lacks HttpOnly flag",
                        status="failed",
                        deduction=0.5,
                        evidence="Missing HttpOnly flag on cookie(s): sessionid",
                    )
                ],
            ),
            "cors_exposure": CategoryResult(score=2.0, max=2.0, is_low=False),
            "frontend": CategoryResult(score=2.0, max=2.0, is_low=False),
        },
        low_security_aspects=[],
        remediations=[],
    )


def test_sanitize_url_strips_query_fragment_and_userinfo() -> None:
    assert (
        sanitize_url("https://user:pass@Example.COM:443/login?token=supersecret#frag")
        == "https://example.com/login"
    )
    assert sanitize_url("http://example.com:80") == "http://example.com/"
    assert sanitize_url("https://example.com:8443/api?key=abc") == "https://example.com:8443/api"


def test_orchestrator_reports_redirect_without_sensitive_query_strings() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.headers["Host"] == "start.example.com":
            return httpx.Response(
                302,
                headers={"Location": "https://final.example.com/home?session=secret_final"},
            )
        return httpx.Response(
            200,
            headers=[("Content-Type", "text/html")],
            stream=_RawStream(b"<html><body>ok</body></html>"),
        )

    fetcher = SafeFetcher(
        resolver=lambda host, port: ["93.184.216.34"],
        client_factory=lambda timeout: httpx.AsyncClient(
            transport=httpx.MockTransport(handler),
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        ),
    )

    resp = asyncio.run(
        run_scan(
            "https://start.example.com/login?token=secret_entered",
            resolver=lambda host, port: ["93.184.216.34"],
            fetcher=fetcher,
            cert_probe=lambda t, timeout: CertProbeResult(status="passed", evidence="ok"),
            legacy_probe=lambda t, ver, label, timeout: LegacyTlsResult(
                version=label, status="passed", evidence="rejected"
            ),
        )
    )

    assert resp.redirected is True
    assert resp.entered_url == "https://start.example.com/login"
    assert resp.final_url == "https://final.example.com/home"
    assert resp.target == "https://final.example.com/home"
    dumped = json.dumps(resp.model_dump(mode="json"))
    assert "secret_entered" not in dumped
    assert "secret_final" not in dumped


def test_ui_renders_failed_evidence_for_non_low_categories_and_redirect_urls() -> None:
    js = (Path(__file__).resolve().parent.parent / "static" / "app.js").read_text(encoding="utf-8")
    assert "data.redirected && data.entered_url && data.final_url" in js
    assert "Entered: " in js
    assert "Final: " in js
    assert "const failedFindings = (cat.findings || []).filter" in js
    assert "categoriesList.appendChild(card);" in js
    assert "Evidence: " in js


def test_cli_exit_codes_and_redirect_output(monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    async def ok_scan(url, **kwargs):
        return _sample_response(
            score=8.5,
            redirected=True,
            entered_url="https://start.example.com/a",
            final_url="https://end.example.com/b",
        )

    monkeypatch.setattr(cli, "run_scan", ok_scan)
    assert cli.main(["https://start.example.com/a?token=nope", "--fail-below", "8.5"]) == 0
    out = capsys.readouterr().out
    assert "Entered: https://start.example.com/a" in out
    assert "Final:   https://end.example.com/b" in out
    assert "sessionid" in out
    assert "token=nope" not in out

    # Score below threshold -> exit 1
    assert cli.main(["https://start.example.com/a", "--fail-below", "9.0"]) == 1
    err = capsys.readouterr().err
    assert "below threshold" in err

    # JSON output mode
    assert cli.main(["https://start.example.com/a", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["redirected"] is True
    assert payload["entered_url"] == "https://start.example.com/a"

    # Not rated (overall_score=None) -> exit 1
    async def unrated_scan(url, **kwargs):
        return _sample_response(score=None)

    monkeypatch.setattr(cli, "run_scan", unrated_scan)
    assert cli.main(["https://expired.example.com/"]) == 1

    # SSRF / scan error -> exit 2
    async def ssrf_scan(url, **kwargs):
        raise SSRFError("blocked")

    monkeypatch.setattr(cli, "run_scan", ssrf_scan)
    assert cli.main(["http://127.0.0.1"]) == 2

    # Exposure check without --authorized -> exit 2
    assert cli.main(["https://example.com", "--include-exposure-checks"]) == 2

    # Invalid --fail-below -> exit 2
    assert cli.main(["https://example.com", "--fail-below", "11.0"]) == 2
