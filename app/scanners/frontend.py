"""Passive frontend content scanner (never downloads external scripts or assets)."""

from __future__ import annotations

import re

from bs4 import BeautifulSoup, Comment

from app.schemas import Finding
from app.scoring import DEDUCTIONS
from app.security.fetcher import SafeResponse
from app.security.masking import mask_secret, redact_text

_OWASP_CRYPTO = "OWASP A02:2021 - Cryptographic Failures"
_OWASP_MISCONFIG = "OWASP A05:2021 - Security Misconfiguration"

# High-confidence secret patterns ONLY (publishable keys like pk_live_/pk_test_ excluded)
_HIGH_CONFIDENCE_SECRETS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "Private key block",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    ("Stripe secret key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("API secret key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b")),
)

_PUBLIC_KEY_PREFIXES = ("pk_live_", "pk_test_")

_STACK_TRACE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Python traceback", re.compile(r"Traceback \(most recent call last\):")),
    (
        "Java/C# stack trace",
        re.compile(r"\b(?:java\.lang\.\w*Exception|System\.\w*Exception|Stack Trace:)\b"),
    ),
    (
        "PHP error trace",
        re.compile(r"\b(?:Fatal error:|Uncaught \w+Exception).*\.php\b", re.IGNORECASE),
    ),
    (
        "Werkzeug debugger",
        re.compile(r"Werkzeug Debugger", re.IGNORECASE),
    ),
)

_RISKY_COMMENT_RE = re.compile(
    r"(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|debug\s*[:=]|internal\s+(?:url|ip|endpoint|admin)|staging\s+(?:url|server|admin))\b"
)

# Tags whose http:// URLs constitute mixed content on an HTTPS page (NOT <a>!)
_MIXED_CONTENT_ATTRS: tuple[tuple[str, str], ...] = (
    ("script", "src"),
    ("img", "src"),
    ("iframe", "src"),
    ("source", "src"),
    ("video", "src"),
    ("audio", "src"),
    ("embed", "src"),
    ("object", "data"),
)
_MIXED_LINK_RELS = {"stylesheet", "icon", "shortcut", "preload", "modulepreload"}


def _find_secrets(html: str, inline_scripts: list[str]) -> list[str]:
    """Return masked descriptions of high-confidence secrets only."""
    haystack = html + "\n" + "\n".join(inline_scripts)
    hits: list[str] = []
    seen_masked: set[str] = set()

    for label, pattern in _HIGH_CONFIDENCE_SECRETS:
        for match in pattern.finditer(haystack):
            value = match.group(0)
            if value.startswith(_PUBLIC_KEY_PREFIXES):
                continue
            masked = mask_secret(value)
            if masked not in seen_masked:
                seen_masked.add(masked)
                hits.append(f"{label}: {masked}")
    return hits


def _find_mixed_content(soup: BeautifulSoup) -> list[str]:
    urls: list[str] = []
    seen: set[str] = set()

    def _record(raw_val: object) -> None:
        if not isinstance(raw_val, str):
            return
        cleaned = raw_val.strip()
        if cleaned.lower().startswith("http://") and cleaned not in seen:
            seen.add(cleaned)
            urls.append(cleaned)

    for tag_name, attr in _MIXED_CONTENT_ATTRS:
        for tag in soup.find_all(tag_name):
            _record(tag.get(attr))

    for link in soup.find_all("link"):
        rels = link.get("rel") or []
        if isinstance(rels, str):
            rels = [rels]
        rel_set = {r.strip().lower() for r in rels}
        if rel_set & _MIXED_LINK_RELS:
            _record(link.get("href"))

    return urls


def _find_stack_traces_or_comments(html: str, soup: BeautifulSoup) -> list[str]:
    hits: list[str] = []
    for label, pattern in _STACK_TRACE_PATTERNS:
        if pattern.search(html):
            hits.append(label)

    risky_comments = 0
    for comment in soup.find_all(string=lambda s: isinstance(s, Comment)):
        text = str(comment).strip()
        # Ignore harmless IE conditional comments
        if text.lower().startswith("[if "):
            continue
        if _RISKY_COMMENT_RE.search(text):
            risky_comments += 1

    if risky_comments:
        hits.append(f"{risky_comments} risky HTML comment(s)")

    return hits


def scan_frontend(response: SafeResponse) -> list[Finding]:
    """Passively inspect HTML and inline JS without fetching external resources."""
    html = response.body.decode("utf-8", errors="ignore")
    soup = BeautifulSoup(html, "html.parser")
    is_https = response.final_url.lower().startswith("https://")

    inline_scripts = [
        tag.string or ""
        for tag in soup.find_all("script")
        if not tag.get("src") and (tag.string or "").strip()
    ]

    findings: list[Finding] = []

    # 1. High-confidence secrets in HTML or inline JS (masked before leaving scanner)
    secret_hits = _find_secrets(html, inline_scripts)
    if secret_hits:
        findings.append(
            Finding(
                check_id="frontend.secret_exposed",
                title="Secret in HTML or inline JavaScript",
                status="failed",
                deduction=DEDUCTIONS["frontend.secret_exposed"],
                evidence=redact_text("; ".join(secret_hits[:5])),
                owasp_ref=_OWASP_CRYPTO,
            )
        )
    else:
        findings.append(
            Finding(
                check_id="frontend.no_secret_exposed",
                title="No exposed secrets detected",
                status="passed",
                evidence="No high-confidence secret patterns found in HTML or inline scripts",
                owasp_ref=_OWASP_CRYPTO,
            )
        )

    # 2. Mixed content (only on HTTPS pages; ignores ordinary <a> links)
    if not is_https:
        findings.append(
            Finding(
                check_id="frontend.mixed_content_na",
                title="Mixed content check not applicable (HTTP page)",
                status="info",
                evidence="Page is served over HTTP; mixed content applies only to HTTPS pages",
                owasp_ref=_OWASP_CRYPTO,
            )
        )
    else:
        mixed_urls = _find_mixed_content(soup)
        if mixed_urls:
            sample = ", ".join(mixed_urls[:5])
            findings.append(
                Finding(
                    check_id="frontend.mixed_content",
                    title="Mixed content detected",
                    status="failed",
                    deduction=DEDUCTIONS["frontend.mixed_content"],
                    evidence=f"HTTP resource(s) loaded on HTTPS page: {sample}",
                    owasp_ref=_OWASP_CRYPTO,
                )
            )
        else:
            findings.append(
                Finding(
                    check_id="frontend.no_mixed_content",
                    title="No mixed content detected",
                    status="passed",
                    evidence="No http:// scripts, styles, images, media, or frames found on HTTPS page",
                    owasp_ref=_OWASP_CRYPTO,
                )
            )

    # 3. Stack traces or risky HTML comments
    trace_hits = _find_stack_traces_or_comments(html, soup)
    if trace_hits:
        findings.append(
            Finding(
                check_id="frontend.stack_trace_or_comment",
                title="Stack trace or risky HTML comment",
                status="failed",
                deduction=DEDUCTIONS["frontend.stack_trace_or_comment"],
                evidence=redact_text("; ".join(trace_hits)),
                owasp_ref=_OWASP_MISCONFIG,
            )
        )
    else:
        findings.append(
            Finding(
                check_id="frontend.no_stack_trace_or_comment",
                title="No stack traces or risky HTML comments",
                status="passed",
                evidence="No stack traces or sensitive HTML comments detected",
                owasp_ref=_OWASP_MISCONFIG,
            )
        )

    return findings
