"""Step 3 tests: deterministic scoring engine, SPEC rules, and fixed remediations."""

from __future__ import annotations

import pytest

from app.remediations import REMEDIATION_TEMPLATES, build_remediations, explain_findings_stub
from app.schemas import CategoryName, Finding
from app.scoring import DEDUCTIONS, build_scan_response, compute_scores, rating_for_score


def _empty_findings() -> dict[CategoryName, list[Finding]]:
    return {
        "headers": [],
        "tls": [],
        "cookies": [],
        "cors_exposure": [],
        "frontend": [],
    }


def _fail(check_id: str, title: str, evidence: str | None = None) -> Finding:
    return Finding(
        check_id=check_id,
        title=title,
        status="failed",
        deduction=DEDUCTIONS.get(check_id, 0.0),
        evidence=evidence,
        owasp_ref="OWASP A05:2021 - Security Misconfiguration",
    )


def test_perfect_score_and_ratings() -> None:
    res = compute_scores(_empty_findings())
    assert res.overall_score == 10.0
    assert res.rating == "Strong"
    assert res.incomplete is False
    assert res.score_capped is False
    assert res.low_security_aspects == []

    assert rating_for_score(8.5) == "Strong"
    assert rating_for_score(8.4) == "Moderate"
    assert rating_for_score(6.0) == "Moderate"
    assert rating_for_score(5.9) == "Weak"
    assert rating_for_score(3.5) == "Weak"
    assert rating_for_score(3.4) == "Critical"
    assert rating_for_score(0.0) == "Critical"


def test_category_floors_at_zero() -> None:
    findings = _empty_findings()
    findings["tls"] = [
        _fail("tls.invalid_https", "No valid HTTPS"),
        _fail("tls.no_http_redirect", "No HTTP redirect"),
        _fail("tls.legacy_tls", "TLS 1.0 accepted"),
    ]
    findings["cors_exposure"] = [
        _fail("cors.arbitrary_origin_credentials", "Arbitrary origin with creds"),
        _fail("exposure.directory_listing", "Directory listing"),
        _fail("exposure.no_security_txt", "No security.txt"),
        _fail("exposure.exposed_env_or_git", "Exposed .env"),
    ]

    res = compute_scores(findings)
    assert res.categories["tls"].score == 0.0
    assert res.categories["cors_exposure"].score == 0.0
    assert res.categories["tls"].is_low is True
    assert res.categories["cors_exposure"].is_low is True


def test_exactly_60_percent_is_not_low() -> None:
    findings = _empty_findings()
    # frontend max = 2.0; missing mixed_content (0.7) -> 1.3; missing csp? Let's use headers/cors:
    # headers max = 2.5; 0.8 + 0.2 = 1.0 -> 1.5 / 2.5 = 0.60 EXACTLY
    findings["headers"] = [
        _fail("headers.csp_missing", "CSP missing"),
        _fail("headers.referrer_policy_missing", "Referrer-Policy missing"),
    ]
    # Just below 60%: cookies max = 1.5; 0.6 + 0.5 = 1.1 -> 0.4 / 1.5 = 0.2667 (Low)
    findings["cookies"] = [
        _fail("cookies.missing_secure", "Cookie lacks Secure"),
        _fail("cookies.missing_httponly", "Cookie lacks HttpOnly"),
    ]

    res = compute_scores(findings)
    assert res.categories["headers"].score == pytest.approx(1.5)
    assert res.categories["headers"].is_low is False
    assert "headers" not in res.low_security_aspects
    assert res.categories["cookies"].is_low is True
    assert res.low_security_aspects == ["cookies"]


def test_exposed_env_or_git_caps_total_at_3_4() -> None:
    findings = _empty_findings()
    findings["cors_exposure"] = [_fail("exposure.exposed_env_or_git", "Exposed .env")]

    res = compute_scores(findings)
    # Without cap: 2.5 + 2.0 + 1.5 + 0.0 + 2.0 = 8.0
    assert res.overall_score == 3.4
    assert res.rating == "Critical"
    assert res.score_capped is True
    assert ".env" in (res.cap_reason or "")


def test_live_secret_caps_total_at_3_4_and_redacts_evidence() -> None:
    findings = _empty_findings()
    secret = "sk_live_1234567890abcdef9999"
    findings["frontend"] = [
        _fail("frontend.secret_exposed", "Secret in inline JS", evidence=f"key={secret}")
    ]

    res = compute_scores(findings)
    assert res.overall_score == 3.4
    assert res.rating == "Critical"
    assert res.score_capped is True
    evidence = res.categories["frontend"].findings[0].evidence or ""
    assert secret not in evidence
    assert "****" in evidence


def test_cookie_deduction_applies_once_per_flag() -> None:
    findings = _empty_findings()
    findings["cookies"] = [
        _fail("cookies.missing_httponly", "Cookie a lacks HttpOnly"),
        _fail("cookies.missing_httponly", "Cookie b lacks HttpOnly"),
    ]

    res = compute_scores(findings)
    # 1.5 - 0.5 (once) = 1.0
    assert res.categories["cookies"].score == pytest.approx(1.0)


def test_skipped_is_not_incomplete_and_not_tested_is_incomplete() -> None:
    findings_skipped = _empty_findings()
    findings_skipped["cors_exposure"] = [
        Finding(check_id="exposure.env", title="/.env", status="skipped"),
        Finding(check_id="exposure.git", title="/.git/config", status="skipped"),
    ]
    res_skipped = compute_scores(findings_skipped)
    assert res_skipped.overall_score == 10.0
    assert res_skipped.incomplete is False
    assert res_skipped.categories["cors_exposure"].skipped == ["/.env", "/.git/config"]

    findings_not_tested = _empty_findings()
    findings_not_tested["tls"] = [
        Finding(check_id="tls.legacy_tls", title="TLS 1.0/1.1 probe", status="not_tested"),
    ]
    res_not_tested = compute_scores(findings_not_tested)
    assert res_not_tested.overall_score == 10.0
    assert res_not_tested.incomplete is True
    assert res_not_tested.categories["tls"].not_tested == ["TLS 1.0/1.1 probe"]


def test_low_security_aspects_sorted_worst_first() -> None:
    findings = _empty_findings()
    # headers: 2.5 - 0.8 - 0.6 = 1.1 -> 44%
    findings["headers"] = [
        _fail("headers.csp_missing", "CSP missing"),
        _fail("headers.hsts_missing", "HSTS missing"),
    ]
    # cookies: 1.5 - 0.6 - 0.5 = 0.4 -> 26.7%
    findings["cookies"] = [
        _fail("cookies.missing_secure", "Cookie lacks Secure"),
        _fail("cookies.missing_httponly", "Cookie lacks HttpOnly"),
    ]

    res = compute_scores(findings)
    assert res.low_security_aspects == ["cookies", "headers"]


def test_all_spec_checks_have_remediation_templates() -> None:
    assert set(DEDUCTIONS.keys()) == set(REMEDIATION_TEMPLATES.keys())

    rems = build_remediations(
        [
            _fail("headers.hsts_missing", "HSTS missing"),
            _fail("headers.hsts_missing", "HSTS missing duplicate"),
        ]
    )
    assert len(rems) == 1
    assert "Strict-Transport-Security" in rems[0].fix_snippet
    assert rems[0].owasp_ref is not None


def test_build_scan_response_and_ai_stub() -> None:
    findings = _empty_findings()
    findings["headers"] = [_fail("headers.hsts_missing", "HSTS missing")]
    resp = build_scan_response("https://example.com", findings)
    assert resp.overall_score == 9.4
    assert resp.rating == "Strong"
    assert len(resp.remediations) == 1

    assert explain_findings_stub(["HSTS missing"], enabled=False) == {}
    stub = explain_findings_stub(["HSTS missing"], enabled=True)
    assert "HSTS missing" in stub
