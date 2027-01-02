"""FastAPI backend for SafeScan."""

from __future__ import annotations

import logging
import re
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.config import DEFAULT_SETTINGS, Settings
from app.orchestrator import AuthorizationRequiredError, run_scan
from app.rate_limit import SlidingWindowRateLimiter, extract_client_ip
from app.schemas import ErrorResponse, ScanRequest, ScanResponse
from app.security.fetcher import (
    FetchError,
    ResponseTooLargeError,
    ScanTimeoutError,
    TooManyRedirectsError,
)
from app.security.masking import SecretMaskingFilter
from app.security.ssrf import SSRFError

logger = logging.getLogger("safescan")

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(r"(?:\b|\[)(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:\b|\])")
_STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


def _configure_logging() -> None:
    root = logging.getLogger("safescan")
    if not any(isinstance(f, SecretMaskingFilter) for f in root.filters):
        root.addFilter(SecretMaskingFilter())


def _strip_ips(message: str) -> str:
    """Remove IP literals from error responses so internal IPs are never leaked."""
    cleaned = _IPV4_RE.sub("[redacted-ip]", message)
    cleaned = _IPV6_RE.sub("[redacted-ip]", cleaned)
    return cleaned


def _error_response(status_code: int, error: str, detail: str | None = None) -> JSONResponse:
    payload = ErrorResponse(error=error, detail=detail).model_dump()
    return JSONResponse(status_code=status_code, content=payload)


def create_app(
    settings: Settings | None = None,
    *,
    rate_limiter: SlidingWindowRateLimiter | None = None,
    scan_runner=None,
) -> FastAPI:
    """Create and configure the FastAPI application."""
    _configure_logging()
    cfg = settings or Settings.from_env()
    limiter = rate_limiter or SlidingWindowRateLimiter(
        max_requests=cfg.rate_limit_requests,
        window_seconds=cfg.rate_limit_window_seconds,
    )
    execute_scan = scan_runner or run_scan

    app = FastAPI(
        title="SafeScan",
        version="1.0.0",
        description="Passive, non-intrusive web security posture & exposure checker.",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self'; connect-src 'self'; object-src 'none'; "
            "base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
        )
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault(
            "Referrer-Policy", "strict-origin-when-cross-origin"
        )
        response.headers.setdefault(
            "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
        )
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        # Always return 400 (never 422) with clean, non-traceback detail
        messages = []
        for err in exc.errors():
            loc = ".".join(str(p) for p in err.get("loc", ()) if p != "body")
            msg = err.get("msg", "Invalid value")
            messages.append(f"{loc}: {msg}" if loc else msg)
        detail = "; ".join(messages) or "Invalid request payload"
        return _error_response(400, "Invalid request", detail)

    @app.exception_handler(Exception)
    async def unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled error during request")
        return _error_response(500, "Internal server error", "An unexpected error occurred")

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/config")
    async def client_config() -> dict[str, bool]:
        return {"allow_exposure_checks": cfg.allow_exposure_checks}

    if _STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

        @app.get("/")
        async def index() -> FileResponse:
            return FileResponse(_STATIC_DIR / "index.html")

    @app.post(
        "/api/scan",
        response_model=ScanResponse,
        responses={
            400: {"model": ErrorResponse},
            429: {"model": ErrorResponse},
            502: {"model": ErrorResponse},
            504: {"model": ErrorResponse},
        },
    )
    async def scan_endpoint(request: Request, payload: ScanRequest):
        client_ip = extract_client_ip(
            request,
            trusted_proxy_count=cfg.trusted_proxy_count,
        )
        allowed, retry_after = limiter.check(client_ip)
        if not allowed:
            resp = _error_response(
                429,
                "Rate limit exceeded",
                f"Too many scans. Try again in {retry_after} seconds.",
            )
            resp.headers["Retry-After"] = str(retry_after)
            return resp

        if payload.include_exposure_checks and not cfg.allow_exposure_checks:
            return _error_response(
                403,
                "Exposure checks disabled",
                "Exposure checks are disabled on this server.",
            )

        if payload.include_exposure_checks and not payload.authorized:
            return _error_response(
                400,
                "Authorization required",
                "Exposure checks require explicit authorization (authorized=true).",
            )

        try:
            return await execute_scan(
                payload.url,
                include_exposure_checks=payload.include_exposure_checks,
                authorized=payload.authorized,
                settings=cfg,
            )
        except AuthorizationRequiredError as exc:
            return _error_response(400, "Authorization required", str(exc))
        except SSRFError as exc:
            message = str(exc)
            lowered = message.lower()
            if (
                "not a public routable address" in lowered
                or "blocked address" in lowered
                or "localhost" in lowered
                or _IPV4_RE.search(message)
                or _IPV6_RE.search(message)
            ):
                return _error_response(
                    400, "Blocked or invalid URL", "This address is not allowed"
                )
            return _error_response(400, "Blocked or invalid URL", _strip_ips(message))
        except ScanTimeoutError:
            return _error_response(
                504,
                "Scan timed out",
                "Target did not respond within the allowed timeout.",
            )
        except ResponseTooLargeError:
            return _error_response(
                502,
                "Response too large",
                "Target response exceeded the maximum allowed size.",
            )
        except TooManyRedirectsError:
            return _error_response(
                502,
                "Too many redirects",
                "Target exceeded the maximum number of redirects.",
            )
        except FetchError:
            return _error_response(
                502,
                "Fetch failed",
                "Could not fetch the target URL safely.",
            )

    return app


app = create_app()
