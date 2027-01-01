"""Security primitives: SSRF validation, IP-pinned safe fetching, and secret masking."""

from app.security.fetcher import (
    CertificateValidationError,
    FetchError,
    ResponseTooLargeError,
    SafeFetcher,
    SafeResponse,
    ScanTimeoutError,
    TooManyRedirectsError,
)
from app.security.masking import SecretMaskingFilter, mask_secret, redact_text
from app.security.ssrf import (
    SSRFError,
    ValidatedTarget,
    is_public_ip,
    normalize_url,
    parse_obfuscated_ip,
    validate_url_and_resolve,
)

__all__ = [
    "CertificateValidationError",
    "FetchError",
    "ResponseTooLargeError",
    "SSRFError",
    "SafeFetcher",
    "SafeResponse",
    "ScanTimeoutError",
    "SecretMaskingFilter",
    "TooManyRedirectsError",
    "ValidatedTarget",
    "is_public_ip",
    "mask_secret",
    "normalize_url",
    "parse_obfuscated_ip",
    "redact_text",
    "validate_url_and_resolve",
]
