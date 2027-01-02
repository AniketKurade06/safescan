# SafeScan

One-click passive web security posture and exposure checker built with FastAPI.

Live demo: https://safescan-pied.vercel.app

## Passive Scan Disclaimer

SafeScan performs **passive, non-intrusive external configuration and exposure checks only**. It does not run active exploitation payloads (no SQLi, XSS, brute force, or authenticated testing) and does not guarantee detection of deep server-side vulnerabilities such as SQL Injection, RCE, or IDOR. Those require explicit authorization and active DAST or manual penetration testing.

Exposure checks (`/.env` and `/.git/config`) are **only for sites you own or are authorised to test**.

## Setup

```bash
python -m venv .venv
# Windows (PowerShell): .venv\Scripts\Activate.ps1
# macOS / Linux:        source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

### Web UI & API

Start the server:

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/` in a browser, or call `POST /api/scan`:

```bash
curl -X POST http://127.0.0.1:8000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com"}'
```

Root exposure checks (`/.env` and `/.git/config`) are **off by default** and are only for sites you own or are authorised to test. They require both flags:

```json
{
  "url": "https://example.com",
  "include_exposure_checks": true,
  "authorized": true
}
```

### CLI

The CLI uses the same orchestrator, SSRF protection, IP pinning, timeout, and redaction rules as the API:

```bash
python -m app.cli https://example.com --fail-below 7.0
python -m app.cli https://example.com --json
python -m app.cli https://example.com --include-exposure-checks --authorized
```

Exit codes:
- `0`: scan succeeded and met `--fail-below` (if provided).
- `1`: score is below `--fail-below`, or no score could be computed (e.g., invalid HTTPS certificate -> `Not rated`).
- `2`: invalid arguments, missing authorization for exposure checks, blocked/invalid URL, timeout, or fetch error.

### Running Tests

```bash
pytest -v
```

## Scoring

Each category starts at its maximum weight, applies fixed deductions per failed check, and floors at `0.0`. The overall score is clamped to `0.0–10.0` and rounded to 1 decimal place.

| Category (max) | Failed check | Deduction |
|---|---|---:|
| HTTP Security Headers (2.5) | CSP missing | 0.8 |
| | CSP present but weak (`unsafe-inline` or wildcard sources) | 0.4 |
| | HSTS missing | 0.6 |
| | No framing protection (`X-Frame-Options` or CSP `frame-ancestors`) | 0.4 |
| | `X-Content-Type-Options: nosniff` missing | 0.3 |
| | `Referrer-Policy` missing | 0.2 |
| | `Permissions-Policy` missing | 0.1 |
| | `Server` or `X-Powered-By` leaks a version | 0.1 |
| HTTPS & TLS Hygiene (2.0) | No valid HTTPS (expired, self-signed, or wrong-domain cert) | 2.0 |
| | HTTP does not redirect to HTTPS | 0.6 |
| | TLS 1.0 or 1.1 accepted | 0.4 |
| Cookie Security Flags (1.5) | A cookie lacks `Secure` | 0.6 |
| | A cookie lacks `HttpOnly` | 0.5 |
| | A cookie lacks `SameSite` | 0.4 |
| CORS & Exposure (2.0) | Arbitrary origin allowed with credentials | 1.2 |
| | Directory listing | 0.5 |
| | No `security.txt` (`/.well-known/security.txt`) | 0.1 |
| | Exposed `.env` or `.git/config` (opt-in, content-confirmed) | 2.0 |
| Frontend / Passive Content (2.0) | High-confidence secret in HTML or inline JavaScript | 1.0 |
| | Mixed content (`http://` asset on an HTTPS page) | 0.7 |
| | Stack trace or risky HTML comment | 0.3 |

Rules:
- Each cookie deduction applies once regardless of how many cookies fail it; no cookies set awards `1.5`.
- Cookie names are shown in evidence; cookie values are never stored, returned, or logged.
- A confirmed exposed `.env` or `.git/config`, or a detected high-confidence secret, caps the total score at `3.4` (`Critical`). Publishable keys (e.g. `pk_live_`, `pk_test_`) are excluded.
- Categories with `score / max < 0.6` are marked `Low` and listed worst-first under **Needs Attention**.
- Checks that could not run are marked `not_tested` (never `passed`), and the response marks `incomplete: true`.
- When a scan is redirected, both the entered URL and the final URL are shown with query strings and fragments stripped so sensitive query parameters never leak.
- Rating badges: `8.5–10.0` `Strong`, `6.0–8.4` `Moderate`, `3.5–5.9` `Weak`, `0.0–3.4` `Critical`, invalid main-page certificate `Not rated`.

## Security & Limitations

- **SSRF protection:** Allows only `http` and `https` on ports `80` and `443`; resolves DNS and rejects private, loopback, link-local, CGNAT, multicast, and IPv4-mapped IPv6 addresses; pins connections to validated IPs while preserving `Host` and TLS `sni_hostname`; re-validates every redirect hop (max 5); disables environment proxies (`trust_env=False`).
- **Limits:** 5-second per-request timeout, 10-second total scan timeout, bounded streaming response reads (2 MB HTML, 64 KB exposure checks) with zip-bomb protection. CORS checks use `read_body=False` so large homepages do not fail.
- **No crawling or JS execution:** Inspects the target URL (plus standard root paths and opt-in exposure paths) without executing client-side JavaScript or scanning authenticated pages.
- **Rate limiting:** In-memory sliding window (`10` requests per `60` seconds per client IP by default). On Vercel, the in-memory rate limit is per instance, so it is approximate.
- **Fixed remediation templates:** `app/remediations.py` provides static copy-paste snippets. `explain_findings_stub` is a disabled placeholder only; no external LLM is called.

## Deployment

### Vercel

1. Import this repository into Vercel as a FastAPI project (`app/main.py` exposes `app`).
2. Add the environment variable:
   - `SAFESCAN_TRUSTED_PROXY_COUNT=1` so rate limiting reads the client IP added by Vercel's proxy rather than a spoofed leftmost `X-Forwarded-For` entry.
   - Optional overrides: `SAFESCAN_REQUEST_TIMEOUT`, `SAFESCAN_SCAN_TIMEOUT`, `SAFESCAN_MAX_REDIRECTS`, `SAFESCAN_MAX_HTML_BYTES`, `SAFESCAN_MAX_EXPOSURE_BYTES`, `SAFESCAN_RATE_LIMIT_REQUESTS`, `SAFESCAN_RATE_LIMIT_WINDOW_SECONDS`.
3. Deploy. On Vercel, the in-memory rate limit is per instance, so it is approximate.

### Docker (Alternative)

Deploy using the included `Dockerfile` (runs as non-root user `safescan` and binds to `${PORT:-8000}`):

```bash
docker build -t safescan .
docker run -p 8000:8000 -e SAFESCAN_TRUSTED_PROXY_COUNT=0 safescan
```

- **Environment variables:**
  - `PORT`: Listening port (defaults to `8000`).
  - `SAFESCAN_TRUSTED_PROXY_COUNT`: Set to `1` behind a single reverse proxy (such as Render) so rate limiting reads the client IP added by the proxy rather than a spoofed leftmost `X-Forwarded-For` entry. Keep `0` when running directly without a proxy.
  - Optional overrides: `SAFESCAN_REQUEST_TIMEOUT`, `SAFESCAN_SCAN_TIMEOUT`, `SAFESCAN_MAX_REDIRECTS`, `SAFESCAN_MAX_HTML_BYTES`, `SAFESCAN_MAX_EXPOSURE_BYTES`, `SAFESCAN_RATE_LIMIT_REQUESTS`, `SAFESCAN_RATE_LIMIT_WINDOW_SECONDS`.
- **Health check path:** `/health`
