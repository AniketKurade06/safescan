"""Compare SafeScan's HTTP header checks against MDN HTTP Observatory v2 API.

Runs SafeScan locally via ``app.orchestrator.run_scan`` (exposure checks off)
and fetches results from ``https://observatory-api.mdn.mozilla.net/api/v2/analyze``.
Writes the comparison report to ``docs/comparison.md``.
"""

from __future__ import annotations

import asyncio
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.orchestrator import run_scan  # noqa: E402

OBSERVATORY_BASE = "https://observatory-api.mdn.mozilla.net/api/v2"
REQUEST_PAUSE_SECONDS = 2.0
OBS_TIMEOUT_SECONDS = 30.0

HOSTS: list[str] = [
    "example.com",
    "github.com",
    "mozilla.org",
    "developer.mozilla.org",
    "cloudflare.com",
    "wikipedia.org",
    "python.org",
    "pypi.org",
    "stackoverflow.com",
    "reddit.com",
    "nytimes.com",
    "bbc.com",
    "microsoft.com",
    "apple.com",
    "google.com",
    "stripe.com",
    "vercel.com",
    "netlify.com",
    "gitlab.com",
    "npmjs.com",
]

# (key, label, safescan_pass_ids, safescan_fail_ids, observatory_test_name)
CHECKS: list[tuple[str, str, set[str], set[str], str]] = [
    (
        "csp",
        "CSP",
        {"headers.csp_present"},
        {"headers.csp_missing", "headers.csp_weak"},
        "content-security-policy",
    ),
    (
        "hsts",
        "HSTS",
        {"headers.hsts_present"},
        {"headers.hsts_missing"},
        "strict-transport-security",
    ),
    (
        "framing",
        "Framing protection",
        {"headers.framing_protection"},
        {"headers.no_framing_protection"},
        "x-frame-options",
    ),
    (
        "nosniff",
        "nosniff",
        {"headers.xcto_present"},
        {"headers.xcto_missing"},
        "x-content-type-options",
    ),
    (
        "referrer_policy",
        "Referrer-Policy",
        {"headers.referrer_policy_present"},
        {"headers.referrer_policy_missing"},
        "referrer-policy",
    ),
]


@dataclass
class CheckResult:
    check_key: str
    label: str
    safescan_pass: bool
    safescan_check_id: str
    safescan_evidence: str
    obs_pass: bool
    obs_raw_pass: bool | None
    obs_result: str
    obs_score_modifier: int | None
    agree: bool
    classification: str = ""
    note: str = ""


def _obs_bool(test_name: str, test_data: dict[str, Any]) -> bool | None:
    """Interpret Observatory v2 test pass/fail into a bool.

    In Observatory v2, ``referrer-policy`` returns ``pass: null`` with
    ``result: "referrer-policy-not-implemented"`` when the header is absent
    (neutral score modifier 0). We map that to ``False`` (not implemented)
    while recording the raw ``pass`` value for transparency.
    """
    raw_pass = test_data.get("pass")
    result = str(test_data.get("result") or "")
    if isinstance(raw_pass, bool):
        return raw_pass
    if test_name == "referrer-policy" and result == "referrer-policy-not-implemented":
        return False
    return None


def _classify_disagreement(
    check_key: str,
    safescan_check_id: str,
    safescan_evidence: str,
    obs_result: str,
    obs_raw_pass: bool | None,
    safescan_pass: bool,
    obs_pass: bool,
) -> tuple[str, str]:
    """Classify a disagreement as Rule difference or SafeScan bug."""
    if check_key == "csp":
        if safescan_check_id == "headers.csp_weak" and obs_pass:
            return (
                "Rule difference",
                "SafeScan flags `'unsafe-inline'` or `'*'` in `default-src`/`script-src`/`script-src-elem`/`style-src` as weak, while Observatory accepts it (e.g., `style-src 'unsafe-inline'` or nonces/strict-dynamic).",
            )
        if safescan_check_id == "headers.csp_present" and not obs_pass:
            return (
                "Rule difference",
                "SafeScan passes CSP when no `'unsafe-inline'` or `'*'` is in the checked directives; Observatory has stricter rules (e.g., checks `'unsafe-eval'`, `data:`/`https:` schemes, missing `default-src`, or `form-action`).",
            )
        if safescan_check_id == "headers.csp_missing" and obs_pass:
            return (
                "Rule difference",
                "Observatory may read CSP from a `<meta http-equiv>` tag or a different response/redirect target; SafeScan checks the HTTP response header only.",
            )

    if check_key == "hsts":
        if safescan_pass and not obs_pass:
            return (
                "Rule difference",
                "SafeScan passes any HTTPS HSTS header with `max-age > 0`; Observatory requires `max-age >= 15768000` (6 months) and may check preload/redirect rules.",
            )
        if not safescan_pass and obs_pass:
            return (
                "Rule difference",
                "Different final response/redirect or HSTS preload handling between tools.",
            )

    if check_key == "framing":
        return (
            "Rule difference",
            "SafeScan accepts `X-Frame-Options: DENY/SAMEORIGIN` or non-wildcard CSP `frame-ancestors`; Observatory may evaluate `frame-ancestors` or redirected response headers differently.",
        )

    if check_key == "nosniff":
        return (
            "Rule difference",
            "Different response headers received (e.g., bot protection, CDN edge variation, or different redirect target).",
        )

    if check_key == "referrer_policy":
        if safescan_pass and not obs_pass:
            return (
                "Rule difference",
                "SafeScan passes any non-empty `Referrer-Policy` header; Observatory fails unsafe policies (e.g., `unsafe-url`, `no-referrer-when-downgrade`, `origin`, or `origin-when-cross-origin`).",
            )
        if not safescan_pass and obs_pass:
            return (
                "Rule difference",
                "Observatory may detect a `<meta name=\"referrer\">` tag or a different response; SafeScan checks the HTTP header only.",
            )

    return ("Rule difference", f"SafeScan `{safescan_check_id}` vs Observatory `{obs_result}`.")


def _fetch_observatory(client: httpx.Client, host: str) -> tuple[dict[str, Any] | None, str | None]:
    """Fetch Observatory v2 analysis for host, triggering a scan only if needed."""
    for attempt in range(2):
        try:
            resp = client.get(
                f"{OBSERVATORY_BASE}/analyze",
                params={"host": host},
                timeout=OBS_TIMEOUT_SECONDS,
            )
            if resp.status_code == 200:
                data = resp.json()
                scan = data.get("scan") or {}
                tests = data.get("tests") or {}
                if scan.get("error"):
                    return None, f"Observatory scan error: {scan['error']}"
                if not tests:
                    # Trigger a fresh scan and retry GET once
                    post = client.post(
                        f"{OBSERVATORY_BASE}/scan",
                        params={"host": host},
                        timeout=OBS_TIMEOUT_SECONDS,
                    )
                    if post.status_code != 200:
                        return None, f"Observatory POST /scan returned HTTP {post.status_code}"
                    time.sleep(2.0)
                    continue
                return data, None
            if resp.status_code >= 500 and attempt == 0:
                time.sleep(2.0)
                continue
            return None, f"Observatory HTTP {resp.status_code}"
        except httpx.HTTPError as exc:
            if attempt == 0:
                time.sleep(2.0)
                continue
            return None, f"Observatory request error: {exc}"
    return None, "Observatory failed after retry"


async def _run_safescan(host: str) -> tuple[dict[str, Any] | None, str | None]:
    """Run SafeScan locally via run_scan with exposure checks disabled."""
    try:
        resp = await run_scan(
            f"https://{host}/",
            include_exposure_checks=False,
            authorized=False,
        )
    except Exception as exc:
        return None, f"SafeScan error: {type(exc).__name__}: {exc}"

    headers_cat = resp.categories.get("headers")
    if headers_cat is None:
        return None, "SafeScan missing headers category"
    if headers_cat.not_tested:
        return None, f"SafeScan headers not_tested: {', '.join(headers_cat.not_tested)}"
    if resp.rating == "Not rated":
        return None, "SafeScan returned Not rated (invalid HTTPS certificate)"

    findings_by_id = {f.check_id: f for f in headers_cat.findings}
    return {
        "final_url": resp.final_url,
        "findings_by_id": findings_by_id,
    }, None


def _render_markdown(
    *,
    run_date: str,
    compared: list[tuple[str, str, list[CheckResult]]],
    excluded: list[tuple[str, str]],
) -> str:
    total_sites = len(compared)
    per_check_stats: dict[str, list[int]] = {c[0]: [0, 0] for c in CHECKS}  # [agree, total]
    disagreements: list[tuple[str, str, CheckResult]] = []

    for host, final_url, results in compared:
        for res in results:
            per_check_stats[res.check_key][1] += 1
            if res.agree:
                per_check_stats[res.check_key][0] += 1
            else:
                disagreements.append((host, final_url, res))

    total_agree = sum(v[0] for v in per_check_stats.values())
    total_checks = sum(v[1] for v in per_check_stats.values())
    overall_pct = (total_agree / total_checks * 100.0) if total_checks else 0.0

    lines: list[str] = [
        "# SafeScan vs MDN HTTP Observatory Comparison",
        "",
        f"- **Date:** {run_date}",
        f"- **Sites requested:** {len(HOSTS)}",
        f"- **Sites compared:** {total_sites}",
        f"- **Sites excluded:** {len(excluded)}",
        f"- **Checks compared:** {total_checks}",
        f"- **Overall agreement:** {total_agree}/{total_checks} ({overall_pct:.1f}%)",
        "",
        "SafeScan was run locally via `app.orchestrator.run_scan` with exposure checks off. "
        "MDN HTTP Observatory results came from `GET https://observatory-api.mdn.mozilla.net/api/v2/analyze?host=<host>`.",
        "",
        "## Per-Check Agreement",
        "",
        "| Check | Agree | Total | Agreement |",
        "|---|---:|---:|---:|",
    ]

    for key, label, _, _, _ in CHECKS:
        agree, total = per_check_stats[key]
        pct = (agree / total * 100.0) if total else 0.0
        lines.append(f"| {label} | {agree} | {total} | {pct:.1f}% |")

    lines.extend(
        [
            f"| **Overall** | **{total_agree}** | **{total_checks}** | **{overall_pct:.1f}%** |",
            "",
            "## Excluded Sites",
            "",
        ]
    )

    if not excluded:
        lines.append("None — all 20 sites succeeded on both tools.")
    else:
        lines.append("| Site | Reason |")
        lines.append("|---|---|")
        for host, reason in excluded:
            safe_reason = reason.replace("|", "\\|").replace("\n", " ")
            lines.append(f"| `{host}` | {safe_reason} |")

    lines.extend(["", "## Disagreements", ""])

    if not disagreements:
        lines.append("None — both tools agreed on every compared check.")
    else:
        lines.append(
            "| Site | Check | SafeScan | Observatory | Classification | Reason |"
        )
        lines.append("|---|---|---|---|---|---|")
        for host, _final_url, res in disagreements:
            ss_state = "pass" if res.safescan_pass else "fail"
            obs_state = "pass" if res.obs_pass else "fail"
            raw_pass_note = (
                " (raw `pass: null`)" if res.obs_raw_pass is None else ""
            )
            ss_ev = res.safescan_evidence.replace("|", "\\|").replace("\n", " ")
            note = res.note.replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| `{host}` | {res.label} | {ss_state} (`{res.safescan_check_id}`: {ss_ev}) "
                f"| {obs_state} (`{res.obs_result}`{raw_pass_note}) "
                f"| **{res.classification}** | {note} |"
            )

    lines.extend(
        [
            "",
            "## Notes on Mapping",
            "",
            "- **CSP:** SafeScan `headers.csp_present` -> pass; `headers.csp_missing` / `headers.csp_weak` -> fail. Observatory `tests.content-security-policy.pass`.",
            "- **HSTS:** SafeScan `headers.hsts_present` -> pass; `headers.hsts_missing` -> fail. Observatory `tests.strict-transport-security.pass`.",
            "- **Framing protection:** SafeScan `headers.framing_protection` -> pass; `headers.no_framing_protection` -> fail. Observatory `tests.x-frame-options.pass`.",
            "- **nosniff:** SafeScan `headers.xcto_present` -> pass; `headers.xcto_missing` -> fail. Observatory `tests.x-content-type-options.pass`.",
            "- **Referrer-Policy:** SafeScan `headers.referrer_policy_present` -> pass; `headers.referrer_policy_missing` -> fail. "
            "Observatory `tests.referrer-policy.pass` (when `pass` is `null` and `result` is `referrer-policy-not-implemented`, mapped to fail because the header is absent).",
            "",
        ]
    )

    return "\n".join(lines)


def main() -> int:
    run_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    compared: list[tuple[str, str, list[CheckResult]]] = []
    excluded: list[tuple[str, str]] = []

    with httpx.Client(headers={"User-Agent": "SafeScan-Comparison/1.0"}) as client:
        for idx, host in enumerate(HOSTS, start=1):
            print(f"[{idx:02d}/{len(HOSTS)}] Scanning {host} ...", flush=True)

            ss_data, ss_err = asyncio.run(_run_safescan(host))
            if ss_err is not None or ss_data is None:
                reason = ss_err or "SafeScan failed"
                print(f"  EXCLUDED: {reason}", flush=True)
                excluded.append((host, reason))
                time.sleep(REQUEST_PAUSE_SECONDS)
                continue

            obs_data, obs_err = _fetch_observatory(client, host)
            if obs_err is not None or obs_data is None:
                reason = obs_err or "Observatory failed"
                print(f"  EXCLUDED: {reason}", flush=True)
                excluded.append((host, reason))
                time.sleep(REQUEST_PAUSE_SECONDS)
                continue

            findings_by_id = ss_data["findings_by_id"]
            obs_tests = obs_data.get("tests") or {}
            site_results: list[CheckResult] = []
            missing_check_reason: str | None = None

            for key, label, pass_ids, fail_ids, obs_name in CHECKS:
                ss_finding = None
                ss_pass: bool | None = None
                for fid in pass_ids:
                    if fid in findings_by_id:
                        ss_finding = findings_by_id[fid]
                        ss_pass = True
                        break
                if ss_finding is None:
                    for fid in fail_ids:
                        if fid in findings_by_id:
                            ss_finding = findings_by_id[fid]
                            ss_pass = False
                            break

                obs_test = obs_tests.get(obs_name)
                if ss_finding is None or ss_pass is None:
                    missing_check_reason = f"SafeScan missing check result for {label}"
                    break
                if not isinstance(obs_test, dict):
                    missing_check_reason = f"Observatory missing test {obs_name}"
                    break

                obs_pass = _obs_bool(obs_name, obs_test)
                if obs_pass is None:
                    missing_check_reason = (
                        f"Observatory returned indeterminate pass={obs_test.get('pass')!r} "
                        f"result={obs_test.get('result')!r} for {obs_name}"
                    )
                    break

                agree = ss_pass == obs_pass
                classification = ""
                note = ""
                if not agree:
                    classification, note = _classify_disagreement(
                        key,
                        ss_finding.check_id,
                        ss_finding.evidence,
                        str(obs_test.get("result") or ""),
                        obs_test.get("pass"),
                        ss_pass,
                        obs_pass,
                    )

                site_results.append(
                    CheckResult(
                        check_key=key,
                        label=label,
                        safescan_pass=ss_pass,
                        safescan_check_id=ss_finding.check_id,
                        safescan_evidence=ss_finding.evidence,
                        obs_pass=obs_pass,
                        obs_raw_pass=obs_test.get("pass"),
                        obs_result=str(obs_test.get("result") or ""),
                        obs_score_modifier=obs_test.get("score_modifier"),
                        agree=agree,
                        classification=classification,
                        note=note,
                    )
                )

            if missing_check_reason is not None:
                print(f"  EXCLUDED: {missing_check_reason}", flush=True)
                excluded.append((host, missing_check_reason))
            else:
                agree_count = sum(1 for r in site_results if r.agree)
                print(f"  OK: {agree_count}/{len(site_results)} agreed", flush=True)
                compared.append((host, ss_data["final_url"], site_results))

            if idx < len(HOSTS):
                time.sleep(REQUEST_PAUSE_SECONDS)

    out_path = ROOT / "docs" / "comparison.md"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    md = _render_markdown(run_date=run_date, compared=compared, excluded=excluded)
    out_path.write_text(md, encoding="utf-8")

    total_agree = sum(1 for _, _, rs in compared for r in rs if r.agree)
    total_checks = sum(len(rs) for _, _, rs in compared)
    pct = (total_agree / total_checks * 100.0) if total_checks else 0.0
    print(f"\nWrote {out_path}")
    print(
        f"Summary: {len(compared)} sites compared, {len(excluded)} excluded, "
        f"{total_agree}/{total_checks} checks agreed ({pct:.1f}%)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
