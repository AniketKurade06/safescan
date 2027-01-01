"""SafeScan command-line interface using the same safety rules as the API."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from collections.abc import Sequence

from app.config import Settings
from app.orchestrator import AuthorizationRequiredError, run_scan
from app.schemas import ScanResponse
from app.security.fetcher import FetchError, ScanTimeoutError
from app.security.masking import SecretMaskingFilter
from app.security.ssrf import SSRFError

_CATEGORY_LABELS = {
    "headers": "HTTP Security Headers",
    "tls": "HTTPS & TLS Hygiene",
    "cookies": "Cookie Security Flags",
    "cors_exposure": "CORS & Exposure",
    "frontend": "Frontend / Passive Content",
}


def _configure_logging() -> None:
    root = logging.getLogger("safescan")
    if not any(isinstance(f, SecretMaskingFilter) for f in root.filters):
        root.addFilter(SecretMaskingFilter())


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="safescan",
        description="Run a passive SafeScan web security posture check.",
    )
    parser.add_argument("url", help="Public http:// or https:// URL to scan")
    parser.add_argument(
        "--fail-below",
        type=float,
        default=None,
        help="Exit non-zero if overall_score is strictly below this threshold (0.0-10.0).",
    )
    parser.add_argument(
        "--include-exposure-checks",
        action="store_true",
        help="Also check /.env and /.git/config (requires --authorized).",
    )
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm you are authorised to run exposure checks against this target.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Print the full ScanResponse JSON report to stdout.",
    )
    return parser


def _format_text_report(report: ScanResponse) -> str:
    lines: list[str] = []
    if report.redirected and report.entered_url and report.final_url:
        lines.append(f"Entered: {report.entered_url}")
        lines.append(f"Final:   {report.final_url}")
    else:
        lines.append(f"Target:  {report.final_url or report.target}")

    if report.overall_score is None:
        lines.append(f"Score:   Not rated ({report.rating})")
    else:
        lines.append(f"Score:   {report.overall_score:.1f} / 10 ({report.rating})")

    if report.incomplete:
        lines.append("Status:  Incomplete (one or more checks were not tested)")
    if report.score_capped and report.cap_reason:
        lines.append(f"Capped:  {report.cap_reason}")

    lines.append("")
    for key, label in _CATEGORY_LABELS.items():
        cat = report.categories.get(key)  # type: ignore[arg-type]
        if cat is None:
            continue
        low_tag = " — Low" if cat.is_low else ""
        lines.append(f"- {label}: {cat.score} / {cat.max}{low_tag}")
        for finding in cat.findings:
            if finding.status == "failed":
                ev = f" | Evidence: {finding.evidence}" if finding.evidence else ""
                lines.append(f"    * {finding.title}{ev}")

    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    _configure_logging()
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.fail_below is not None and not (0.0 <= args.fail_below <= 10.0):
        print("Error: --fail-below must be between 0.0 and 10.0.", file=sys.stderr)
        return 2

    if args.include_exposure_checks and not args.authorized:
        print(
            "Error: Exposure checks require explicit authorization (--authorized).",
            file=sys.stderr,
        )
        return 2

    settings = Settings.from_env()
    try:
        report = asyncio.run(
            run_scan(
                args.url,
                include_exposure_checks=args.include_exposure_checks,
                authorized=args.authorized,
                settings=settings,
            )
        )
    except AuthorizationRequiredError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except SSRFError:
        print("Error: This address is not allowed or could not be resolved.", file=sys.stderr)
        return 2
    except ScanTimeoutError:
        print("Error: Target did not respond within the allowed timeout.", file=sys.stderr)
        return 2
    except FetchError:
        print("Error: Could not fetch the target URL safely.", file=sys.stderr)
        return 2
    except Exception:
        print("Error: An unexpected error occurred during the scan.", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps(report.model_dump(mode="json"), indent=2))
    else:
        print(_format_text_report(report))

    if report.overall_score is None:
        return 1

    if args.fail_below is not None and report.overall_score < args.fail_below:
        print(
            f"Fail: score {report.overall_score:.1f} is below threshold {args.fail_below:.1f}.",
            file=sys.stderr,
        )
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
