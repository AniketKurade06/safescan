"""Deterministic scoring engine implementing SPEC.md rules exactly."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import ROUND_HALF_UP, Decimal

from app.config import DEFAULT_SETTINGS, Settings
from app.remediations import build_remediations
from app.schemas import CategoryName, CategoryResult, Finding, RatingBadge, ScanResponse
from app.security.masking import redact_text

CATEGORY_ORDER: tuple[CategoryName, ...] = (
    "headers",
    "tls",
    "cookies",
    "cors_exposure",
    "frontend",
)

# Exact deductions from SPEC.md
DEDUCTIONS: dict[str, float] = {
    # Headers (2.5)
    "headers.csp_missing": 0.8,
    "headers.csp_weak": 0.4,
    "headers.hsts_missing": 0.6,
    "headers.no_framing_protection": 0.4,
    "headers.xcto_missing": 0.3,
    "headers.referrer_policy_missing": 0.2,
    "headers.permissions_policy_missing": 0.1,
    "headers.version_leak": 0.1,
    # HTTPS/TLS (2.0)
    "tls.invalid_https": 2.0,
    "tls.no_http_redirect": 0.6,
    "tls.legacy_tls": 0.4,
    # Cookies (1.5) — each applies at most once
    "cookies.missing_secure": 0.6,
    "cookies.missing_httponly": 0.5,
    "cookies.missing_samesite": 0.4,
    # CORS/Exposure (2.0)
    "cors.arbitrary_origin_credentials": 1.2,
    "exposure.directory_listing": 0.5,
    "exposure.no_security_txt": 0.1,
    "exposure.exposed_env_or_git": 2.0,
    # Frontend (2.0)
    "frontend.secret_exposed": 1.0,
    "frontend.mixed_content": 0.7,
    "frontend.stack_trace_or_comment": 0.3,
}

# Check IDs that cap the overall score at 3.4 (Critical) when failed
CAP_TRIGGER_CHECKS: dict[str, str] = {
    "exposure.exposed_env_or_git": "Confirmed exposed .env or .git file",
    "frontend.secret_exposed": "Potential live secret detected in frontend content",
}


def _round_one(value: float) -> float:
    return float(Decimal(str(value)).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))


def _round_two(value: float) -> float:
    return float(Decimal(str(value)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))


def rating_for_score(score: float) -> RatingBadge:
    """Map a 0.0-10.0 rounded score to its PRD rating badge."""
    if score >= 8.5:
        return "Strong"
    if score >= 6.0:
        return "Moderate"
    if score >= 3.5:
        return "Weak"
    return "Critical"


@dataclass(frozen=True)
class ScoreComputation:
    """Intermediate scoring breakdown."""

    categories: dict[CategoryName, CategoryResult]
    overall_score: float
    rating: RatingBadge
    incomplete: bool
    score_capped: bool
    cap_reason: str | None
    low_security_aspects: list[CategoryName]


def compute_scores(
    findings_by_category: dict[CategoryName, list[Finding]],
    *,
    settings: Settings = DEFAULT_SETTINGS,
) -> ScoreComputation:
    """Compute category scores, low flags, incomplete status, and total cap."""
    categories: dict[CategoryName, CategoryResult] = {}
    low_candidates: list[tuple[float, CategoryName]] = []
    incomplete = False
    cap_reasons: list[str] = []

    for cat in CATEGORY_ORDER:
        max_weight = settings.category_max_weights[cat]
        raw_findings = findings_by_category.get(cat, [])
        sanitized_findings: list[Finding] = []

        score = max_weight
        seen_failed_check_ids: set[str] = set()
        issues: list[str] = []
        passed: list[str] = []
        not_tested: list[str] = []
        skipped: list[str] = []
        informational: list[str] = []

        for finding in raw_findings:
            evidence = redact_text(finding.evidence) if finding.evidence else finding.evidence

            if finding.status == "failed":
                # Apply deduction deterministically from SPEC table; cookie checks apply once
                deduction = DEDUCTIONS.get(finding.check_id, finding.deduction)
                if finding.check_id.startswith("cookies.") and finding.check_id in seen_failed_check_ids:
                    applied_deduction = 0.0
                else:
                    applied_deduction = deduction
                    seen_failed_check_ids.add(finding.check_id)
                score -= applied_deduction
                issues.append(finding.title)
                if finding.check_id in CAP_TRIGGER_CHECKS:
                    reason = CAP_TRIGGER_CHECKS[finding.check_id]
                    if reason not in cap_reasons:
                        cap_reasons.append(reason)
                sanitized_findings.append(
                    finding.model_copy(
                        update={"deduction": applied_deduction, "evidence": evidence}
                    )
                )
            elif finding.status == "passed":
                passed.append(finding.title)
                sanitized_findings.append(
                    finding.model_copy(update={"deduction": 0.0, "evidence": evidence})
                )
            elif finding.status == "not_tested":
                incomplete = True
                not_tested.append(finding.title)
                sanitized_findings.append(
                    finding.model_copy(update={"deduction": 0.0, "evidence": evidence})
                )
            elif finding.status == "skipped":
                # Skipped opt-in checks do NOT mark the score as incomplete
                skipped.append(finding.title)
                sanitized_findings.append(
                    finding.model_copy(update={"deduction": 0.0, "evidence": evidence})
                )
            elif finding.status == "info":
                informational.append(finding.title)
                sanitized_findings.append(
                    finding.model_copy(update={"deduction": 0.0, "evidence": evidence})
                )

        # Floor category score at 0.0 and clamp at max_weight
        cat_score = _round_two(max(0.0, min(max_weight, score)))
        ratio = cat_score / max_weight
        # Strictly less than 0.6 is Low; exactly 0.6 (60%) is NOT Low
        is_low = ratio < settings.low_security_threshold
        if is_low:
            low_candidates.append((ratio, cat))

        categories[cat] = CategoryResult(
            score=cat_score,
            max=max_weight,
            is_low=is_low,
            issues=issues,
            passed=passed,
            not_tested=not_tested,
            skipped=skipped,
            informational=informational,
            findings=sanitized_findings,
        )

    low_candidates.sort(key=lambda item: (item[0], item[1]))
    low_security_aspects = [cat for _, cat in low_candidates]

    raw_total = sum(cat.score for cat in categories.values())
    total = _round_one(max(0.0, min(10.0, raw_total)))

    score_capped = False
    cap_reason: str | None = None
    if cap_reasons and total > settings.critical_score_cap:
        total = settings.critical_score_cap
        score_capped = True
        cap_reason = "; ".join(cap_reasons)
    elif cap_reasons:
        # Still record that a cap-triggering issue exists even if score was already <= 3.4
        score_capped = True
        cap_reason = "; ".join(cap_reasons)

    return ScoreComputation(
        categories=categories,
        overall_score=total,
        rating=rating_for_score(total),
        incomplete=incomplete,
        score_capped=score_capped,
        cap_reason=cap_reason,
        low_security_aspects=low_security_aspects,
    )


def build_scan_response(
    target: str,
    findings_by_category: dict[CategoryName, list[Finding]],
    *,
    settings: Settings = DEFAULT_SETTINGS,
    scanned_at: datetime | None = None,
    entered_url: str | None = None,
    final_url: str | None = None,
    redirected: bool = False,
) -> ScanResponse:
    """Build a complete ScanResponse with scores, OWASP refs, and fixed remediations."""
    result = compute_scores(findings_by_category, settings=settings)
    failed_findings = [
        finding
        for cat in CATEGORY_ORDER
        for finding in result.categories[cat].findings
        if finding.status == "failed"
    ]
    remediations = build_remediations(failed_findings)

    return ScanResponse(
        target=target,
        entered_url=entered_url,
        final_url=final_url,
        redirected=redirected,
        scanned_at=scanned_at or datetime.now(timezone.utc),
        overall_score=result.overall_score,
        rating=result.rating,
        incomplete=result.incomplete,
        score_capped=result.score_capped,
        cap_reason=result.cap_reason,
        categories=result.categories,
        low_security_aspects=result.low_security_aspects,
        remediations=remediations,
    )
