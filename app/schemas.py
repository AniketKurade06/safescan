"""Pydantic schemas for SafeScan API requests and responses."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

RatingBadge = Literal["Strong", "Moderate", "Weak", "Critical", "Not rated"]
CheckStatus = Literal["failed", "passed", "not_tested", "skipped", "info"]
CategoryName = Literal["headers", "tls", "cookies", "cors_exposure", "frontend"]


class ScanRequest(BaseModel):
    """Input payload for POST /api/scan."""

    model_config = ConfigDict(extra="forbid")

    url: str = Field(..., min_length=1, max_length=2048)
    include_exposure_checks: bool = False
    authorized: bool = False

    @field_validator("url")
    @classmethod
    def strip_and_require_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("URL must not be empty")
        return cleaned


class Finding(BaseModel):
    """Structured result for a single security check."""

    check_id: str
    title: str
    status: CheckStatus
    deduction: float = Field(default=0.0, ge=0.0)
    evidence: str | None = None
    owasp_ref: str | None = None


class CategoryResult(BaseModel):
    """Scored outcome for one of the 5 passive security categories."""

    score: float = Field(ge=0.0)
    max: float = Field(gt=0.0)
    is_low: bool
    issues: list[str] = Field(default_factory=list)
    passed: list[str] = Field(default_factory=list)
    not_tested: list[str] = Field(default_factory=list)
    skipped: list[str] = Field(default_factory=list)
    informational: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)


class Remediation(BaseModel):
    """Actionable fixed-template remediation item for a finding."""

    issue: str
    impact: str
    fix_snippet: str
    owasp_ref: str | None = None


class ScanResponse(BaseModel):
    """Output payload for a completed POST /api/scan request."""

    target: str
    entered_url: str | None = None
    final_url: str | None = None
    redirected: bool = False
    scanned_at: datetime
    overall_score: float | None = Field(default=None, ge=0.0, le=10.0)
    rating: RatingBadge
    incomplete: bool = False
    score_capped: bool = False
    cap_reason: str | None = None
    categories: dict[CategoryName, CategoryResult]
    low_security_aspects: list[CategoryName] = Field(default_factory=list)
    remediations: list[Remediation] = Field(default_factory=list)


class ErrorResponse(BaseModel):
    """Standardized error response body."""

    error: str
    detail: str | None = None
