"""Secret redaction helpers for screens, API responses, reports, and logs."""

from __future__ import annotations

import logging
import re
from urllib.parse import urlsplit, urlunsplit

# Known intentionally public client-side key prefixes (must not be masked/flagged as secrets)
_PUBLIC_PREFIXES = ("pk_live_", "pk_test_")

# High-confidence secret token patterns
_SECRET_TOKEN_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Private key PEM blocks
    re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
    ),
    # Stripe live/test secret keys
    re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    # AWS access key IDs
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    # GitHub personal access tokens / fine-grained tokens
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    # Slack tokens
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b"),
    # OpenAI / Anthropic style secret keys
    re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b"),
    # Bearer tokens in headers/logs
    re.compile(r"(?i)(Bearer\s+)([A-Za-z0-9._~+/=-]{16,})"),
)

# Generic key=value / "key": "value" assignment patterns
_ASSIGNMENT_PATTERN = re.compile(
    r"""(?i)\b(api[_-]?key|secret|access[_-]?token|auth[_-]?token|password|passwd|private[_-]?key)\b(\s*[:=]\s*["']?)([^\s"',;]{8,})(["']?)"""
)


def mask_secret(value: str) -> str:
    """Mask a secret string, preserving only a tiny non-sensitive hint."""
    if not value:
        return "****"
    if "BEGIN " in value and "PRIVATE KEY" in value:
        return "[REDACTED PRIVATE KEY]"
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}****{value[-4:]}"


def _replace_match(match: re.Match[str]) -> str:
    text = match.group(0)
    if text.startswith(_PUBLIC_PREFIXES):
        return text
    if match.lastindex == 2:
        # Bearer <token>
        return f"{match.group(1)}{mask_secret(match.group(2))}"
    return mask_secret(text)


def _replace_assignment(match: re.Match[str]) -> str:
    key, sep, value, quote = match.group(1), match.group(2), match.group(3), match.group(4)
    if value.startswith(_PUBLIC_PREFIXES):
        return match.group(0)
    return f"{key}{sep}{mask_secret(value)}{quote}"


def sanitize_url(url: str) -> str:
    """Strip userinfo, query string, and fragment so sensitive params never leak."""
    if not url:
        return url
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = host
    if parts.port is not None and not (
        (scheme == "http" and parts.port == 80) or (scheme == "https" and parts.port == 443)
    ):
        netloc = f"{host}:{parts.port}"
    path = parts.path or "/"
    return urlunsplit((scheme, netloc, path, "", ""))


def redact_text(text: str) -> str:
    """Redact all high-confidence secrets from arbitrary text."""
    if not text:
        return text
    redacted = text
    for pattern in _SECRET_TOKEN_PATTERNS:
        redacted = pattern.sub(_replace_match, redacted)
    redacted = _ASSIGNMENT_PATTERN.sub(_replace_assignment, redacted)
    return redacted


class SecretMaskingFilter(logging.Filter):
    """Logging filter that redacts secrets from log messages and string args."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_text(record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(
                redact_text(arg) if isinstance(arg, str) else arg for arg in record.args
            )
        elif isinstance(record.args, dict):
            record.args = {
                k: redact_text(v) if isinstance(v, str) else v
                for k, v in record.args.items()
            }
        return True
