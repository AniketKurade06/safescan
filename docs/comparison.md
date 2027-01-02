# SafeScan vs MDN HTTP Observatory Comparison

- **Date:** 2027-01-02
- **Sites requested:** 20
- **Sites compared:** 19
- **Sites excluded:** 1
- **Checks compared:** 95
- **Overall agreement:** 85/95 (89.5%)

SafeScan was run locally via `app.orchestrator.run_scan` with exposure checks off. MDN HTTP Observatory results came from `GET https://observatory-api.mdn.mozilla.net/api/v2/analyze?host=<host>`.

## Per-Check Agreement

| Check | Agree | Total | Agreement |
|---|---:|---:|---:|
| CSP | 16 | 19 | 84.2% |
| HSTS | 18 | 19 | 94.7% |
| Framing protection | 19 | 19 | 100.0% |
| nosniff | 19 | 19 | 100.0% |
| Referrer-Policy | 13 | 19 | 68.4% |
| **Overall** | **85** | **95** | **89.5%** |

## Excluded Sites

| Site | Reason |
|---|---|
| `google.com` | Observatory request error: The read operation timed out |

## Disagreements

| Site | Check | SafeScan | Observatory | Classification | Reason |
|---|---|---|---|---|---|
| `github.com` | CSP | fail (`headers.csp_weak`: style-src allows 'unsafe-inline') | pass (`csp-implemented-with-unsafe-inline-in-style-src-only`) | **Rule difference** | SafeScan flags `'unsafe-inline'` or `'*'` in `default-src`/`script-src`/`script-src-elem`/`style-src` as weak, while Observatory accepts it (e.g., `style-src 'unsafe-inline'` or nonces/strict-dynamic). |
| `developer.mozilla.org` | CSP | fail (`headers.csp_weak`: style-src allows 'unsafe-inline') | pass (`csp-implemented-with-unsafe-inline-in-style-src-only`) | **Rule difference** | SafeScan flags `'unsafe-inline'` or `'*'` in `default-src`/`script-src`/`script-src-elem`/`style-src` as weak, while Observatory accepts it (e.g., `style-src 'unsafe-inline'` or nonces/strict-dynamic). |
| `pypi.org` | Referrer-Policy | pass (`headers.referrer_policy_present`: Referrer-Policy: origin-when-cross-origin) | fail (`referrer-policy-unsafe`) | **Rule difference** | SafeScan passes any non-empty `Referrer-Policy` header; Observatory fails unsafe policies (e.g., `unsafe-url`, `no-referrer-when-downgrade`, `origin`, or `origin-when-cross-origin`). |
| `bbc.com` | Referrer-Policy | pass (`headers.referrer_policy_present`: Referrer-Policy: no-referrer-when-downgrade) | fail (`referrer-policy-unsafe`) | **Rule difference** | SafeScan passes any non-empty `Referrer-Policy` header; Observatory fails unsafe policies (e.g., `unsafe-url`, `no-referrer-when-downgrade`, `origin`, or `origin-when-cross-origin`). |
| `microsoft.com` | HSTS | pass (`headers.hsts_present`: Strict-Transport-Security: max-age=31536000; includeSubDomains) | fail (`hsts-not-implemented`) | **Rule difference** | SafeScan received `Strict-Transport-Security: max-age=31536000; includeSubDomains`, while Observatory reported `hsts-not-implemented` (different redirect chain or edge/bot response between scanners). |
| `apple.com` | Referrer-Policy | pass (`headers.referrer_policy_present`: Referrer-Policy: no-referrer-when-downgrade) | fail (`referrer-policy-unsafe`) | **Rule difference** | SafeScan passes any non-empty `Referrer-Policy` header; Observatory fails unsafe policies (e.g., `unsafe-url`, `no-referrer-when-downgrade`, `origin`, or `origin-when-cross-origin`). |
| `stripe.com` | CSP | fail (`headers.csp_weak`: style-src allows 'unsafe-inline') | pass (`csp-implemented-with-unsafe-inline-in-style-src-only`) | **Rule difference** | SafeScan flags `'unsafe-inline'` or `'*'` in `default-src`/`script-src`/`script-src-elem`/`style-src` as weak, while Observatory accepts it (e.g., `style-src 'unsafe-inline'` or nonces/strict-dynamic). |
| `stripe.com` | Referrer-Policy | pass (`headers.referrer_policy_present`: Referrer-Policy: no-referrer-when-downgrade) | fail (`referrer-policy-unsafe`) | **Rule difference** | SafeScan passes any non-empty `Referrer-Policy` header; Observatory fails unsafe policies (e.g., `unsafe-url`, `no-referrer-when-downgrade`, `origin`, or `origin-when-cross-origin`). |
| `vercel.com` | Referrer-Policy | pass (`headers.referrer_policy_present`: Referrer-Policy: origin-when-cross-origin) | fail (`referrer-policy-unsafe`) | **Rule difference** | SafeScan passes any non-empty `Referrer-Policy` header; Observatory fails unsafe policies (e.g., `unsafe-url`, `no-referrer-when-downgrade`, `origin`, or `origin-when-cross-origin`). |
| `npmjs.com` | Referrer-Policy | fail (`headers.referrer_policy_missing`: Referrer-Policy header not present) | pass (`referrer-policy-private`) | **Rule difference** | Observatory may detect a `<meta name="referrer">` tag or a different response; SafeScan checks the HTTP header only. |

## Notes on Mapping

- **CSP:** SafeScan `headers.csp_present` -> pass; `headers.csp_missing` / `headers.csp_weak` -> fail. Observatory `tests.content-security-policy.pass`.
- **HSTS:** SafeScan `headers.hsts_present` -> pass; `headers.hsts_missing` -> fail. Observatory `tests.strict-transport-security.pass`.
- **Framing protection:** SafeScan `headers.framing_protection` -> pass; `headers.no_framing_protection` -> fail. Observatory `tests.x-frame-options.pass`.
- **nosniff:** SafeScan `headers.xcto_present` -> pass; `headers.xcto_missing` -> fail. Observatory `tests.x-content-type-options.pass`.
- **Referrer-Policy:** SafeScan `headers.referrer_policy_present` -> pass; `headers.referrer_policy_missing` -> fail. Observatory `tests.referrer-policy.pass` (when `pass` is `null` and `result` is `referrer-policy-not-implemented`, mapped to fail because the header is absent).
