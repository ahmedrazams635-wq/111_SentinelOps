# Security

## Implemented
* **Passwords**: Argon2id; 12+ characters, three character classes; uniform login error and timing.
* **Tokens**: short access JWT, rotating refresh token; reuse revokes the session; server-side session check
  on every request. Algorithm pinned; issuer, type and expiry required.
* **Abuse limits**: rate limits (login by IP and account, refresh, API, ingestion, bad source keys), temporary
  lockout, body-size cap (counted on actual bytes), batch, depth and key limits.
* **RBAC** on every route; raw payloads hidden from Read Only; the last admin cannot be removed.
* **Sources**: 256-bit random keys, only hashes stored, rotation, disable, per-source category allow-list.
* **Untrusted data**: parameterized queries only, escaped `LIKE`, rule fields whitelisted, no `eval`,
  `string.Template` for explanations, `simple_query_string` for search, control characters stripped.
* **Privacy**: secret-named fields and `password=`/`token:` text redacted before storage; logs carry ids,
  counts and error types, never bodies; validation errors do not echo input; raw payloads are not indexed.
* **Audit**: append-only table for sign-ins and administrative and incident changes.
* **Deployment**: secrets from environment only, non-root containers, ports bound to localhost.

## Browser interface
* The access token is held in memory only. The **refresh token is in `localStorage`**, so script running in the
  page could steal it. Mitigations: no HTML injection sinks, a restrictive CSP, rotation with replay
  revocation, a 7-day session limit and a 1-hour idle limit. An HttpOnly cookie with CSRF protection would be
  stronger and needs a backend change.
* Refresh is single-flight and locked across tabs; only a 401 or 422 ends the session.
* Event, alert and note text is rendered as text. Payload values never become external links.
* CSV export prefixes formula-like cells with a quote.
* The production build sets a Content Security Policy by `<meta>`. The web server must add the header form
  with `frame-ancestors 'none'`, `X-Content-Type-Options` and HSTS; `vite preview` is not a production server.
* The idle limit and hidden controls are client-side conveniences. The API enforces authentication and roles.

## Limitations and hardening before real use
* No TLS in the app: put it behind a TLS reverse proxy and set `--forwarded-allow-ips` for real client IPs.
* No MFA, SSO or self-service password reset.
* Syslog is unauthenticated and unencrypted; the peer-IP allow-list is weak (UDP is spoofable). Behind Docker
  networking the peer address may be the gateway. Use only on a trusted segment.
* The compose file disables the OpenSearch security plugin (no published port). Enable it for shared use.
* Redaction is heuristic: secrets in unusual formats can slip through, and keys containing "pass" or "token"
  are redacted even when harmless.
* No encryption at rest and no retention or purge job.
* A database owner can disable the audit triggers; ship audit records elsewhere for tamper evidence.
* If Redis is down, rate limits fall back to per-process counters.
* No third-party security review or penetration test has been performed. `pip-audit` on `requirements.txt`
  and `npm audit` on the frontend reported no known vulnerabilities on 2026-12-30.
