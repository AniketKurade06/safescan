# SafeScan build spec

Follow the PRD (SafeScan_PRD.pdf), with the changes below. If they conflict, this file wins.

## Scoring

Each category starts at its maximum and floors at 0. The total is rounded to 1 decimal place.

| Category (max) | Failed check | Deduction |
|---|---|---|
| Headers (2.5) | CSP missing | 0.8 |
| | CSP present but weak (unsafe-inline or wildcard sources) | 0.4 |
| | HSTS missing | 0.6 |
| | No framing protection (X-Frame-Options or CSP frame-ancestors) | 0.4 |
| | X-Content-Type-Options: nosniff missing | 0.3 |
| | Referrer-Policy missing | 0.2 |
| | Permissions-Policy missing | 0.1 |
| | Server or X-Powered-By leaks a version | 0.1 |
| HTTPS/TLS (2.0) | No valid HTTPS (includes expired or wrong-domain certificate) | 2.0 |
| | HTTP does not redirect to HTTPS | 0.6 |
| | TLS 1.0 or 1.1 accepted | 0.4 |
| Cookies (1.5) | A cookie lacks Secure | 0.6 |
| | A cookie lacks HttpOnly | 0.5 |
| | A cookie lacks SameSite | 0.4 |
| CORS/Exposure (2.0) | Arbitrary origin allowed with credentials | 1.2 |
| | Directory listing | 0.5 |
| | No security.txt (/.well-known/security.txt) | 0.1 |
| | Exposed .env or .git | 2.0 |
| Frontend (2.0) | Secret in HTML or inline JavaScript | 1.0 |
| | Mixed content | 0.7 |
| | Stack trace or risky HTML comment | 0.3 |

Each cookie deduction applies once, however many cookies fail it. No cookies set means full marks.

## Rules

1. A confirmed exposed .env or .git, or a live secret, caps the total score at 3.4. Keys that are meant to be public (for example Stripe publishable keys) are not secrets.
2. A category is low if score / max is below 0.6.
3. A check that could not run is "not tested", never "passed". Show that the total score is incomplete.
4. Confirm exposed files by their content, not only by a 200 status.
5. Mask secrets everywhere: screen, API response, reports and logs.
6. Exposure checks (/.env, /.git/config) are off by default and need an "I am authorised to test this site" checkbox.
7. Version leaks belong under Headers.
8. Fix snippets are fixed templates. Any AI explanation is optional and receives only finding names, never page content.

## Safe fetching (SSRF protection)

- Allow only http and https, on ports 80 and 443.
- Resolve the hostname and reject it if any address is not public, including IPv4-mapped IPv6 and multicast.
- Connect to the validated IP address, keeping the correct Host header and TLS server name.
- Validate every redirect the same way (maximum 5).
- Ignore proxy settings from the environment.
- Limit response size. Use a 5-second timeout per request and a 10-second limit for the whole scan.
