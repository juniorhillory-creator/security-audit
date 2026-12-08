# Security Audit Categories & Adaptive Methodologies

For every applicable category below, apply: **Detection Methodology** -> **Tool Selection** -> **Evidence & False-Positive Check** -> **Remediation & Verification**. Mark non-existent features `NOT APPLICABLE`.

## A. The 16 Core Security Audit Categories

| # | Category | Detection & Static/Dynamic Checks | Tools & Fallbacks | False-Positive Guard & Verification |
|---|---|---|---|---|
| 1 | **Default Credentials & Weak Auth** | Search seed scripts, configs, login handlers for hardcoded passwords, default admin accounts, missing MFA/verification. | `semgrep`, manual auth trace | Verify accounts are active in non-test code; ignore unit-test mocks unless shipped. |
| 2 | **Weak Passwords & Brute-Force** | Inspect password policy, hashing (`Argon2id`/`bcrypt` vs. MD5/SHA/plain), timing-safe compare, login rate limits, progressive throttling, safe lockout. | `semgrep`, manual trace, [api-resource-exhaustion.md](./api-resource-exhaustion.md) | Confirm whether rate limiting exists at API gateway/proxy before flagging missing app-level limiter. |
| 3 | **Exposed API Keys & Secrets** | Scan code, `.env`, build outputs, frontend bundles (`NEXT_PUBLIC_*`), git history for live keys/tokens. **Redact all values.** | `gitleaks --redact`, `trufflehog`, `security-recon.mjs` | Ignore example placeholders (`your_key_here`, `example.com`). Verify if key is public-by-design (e.g., Stripe publishable key). |
| 4 | **IDOR & Broken Access Control** | Trace object/record IDs from request params to DB queries; verify server-side ownership/role checks and DB RLS policies. | Manual authz trace, DB schema/RLS check | Do not assume RLS is enabled just because Supabase/Postgres is used; verify actual `CREATE POLICY` / auth middleware. |
| 5 | **Client-Side Privilege Escalation** | Check if `role`, `isAdmin`, `plan`, `tier` from request body/JWT claims/localStorage is trusted without server-side DB verification. | Manual request-to-DB trace | Confirm backend ignores client-supplied role fields during updates/onboarding. |
| 6 | **Client-Side Security Bypass** | Compare frontend route guards/validation against backend endpoint enforcement. | Manual API vs. UI comparison | Frontend validation is fine for UX if identical validation & authz run on the server. |
| 7 | **AI Prompt Injection & System Prompt Exposure** | Trace untrusted input into prompts, RAG retrieval authz, MCP/tool permissions, and LLM output sinks. | `snyk` (if available), [ai-llm-security.md](./ai-llm-security.md) | Distinguish undesirable output from confirmed security boundary failure. |
| 8 | **API Abuse & Resource Exhaustion** | Check 3-tier rate limits (per-IP, distributed state, auth hardening), `max_tokens`/cost caps, request body size limits, pagination bounds, timeouts, upstream WAF/CDN. | Manual middleware/route review, [api-resource-exhaustion.md](./api-resource-exhaustion.md) | Note if CDN/WAF handles rate limiting externally (`NEEDS_VALIDATION`); never treat middleware presence alone as protection. |
| 9 | **Email Plus-Addressing & Free-Trial Abuse** | Check signup/trial eligibility for raw email string matching vs. canonicalization/abuse controls. | Manual signup/billing trace | Do not auto-classify plus-addressed emails as malicious; focus on trial-abuse controls. |
| 10 | **Automated Account Creation** | Inspect registration endpoints for rate limits, email verification, bot protection, DB uniqueness constraints. | Manual signup flow review | Mark `NOT APPLICABLE` if invite-only/SSO-only. |
| 11 | **Password Reset & Email Bombing** | Check reset token entropy, expiration, single-use invalidation, rate limits, and account enumeration. | Manual reset handler trace | Mark `NOT APPLICABLE` if using managed OAuth/SSO without local passwords. |
| 12 | **Unrestricted File Uploads** | Check max file size, extension allowlist, MIME + magic-byte validation, filename sanitization, private bucket ACLs, archive bomb limits. | `semgrep`, manual upload trace | Verify whether files are served from an isolated domain/CDN with `Content-Disposition: attachment`. |
| 13 | **Exposed Staging & Dev Environments** | Check configs/docs for public dev/staging URLs, debug flags (`DEBUG=True`), test credentials. | Manual config inspection | Verify actual exposure; never probe unauthorized external hosts. |
| 14 | **Exposed Env & Config Files** | Check `.gitignore`, Dockerfiles, `public/` dirs, CI/CD, and web server rules for `.env`, `.git`, backups. | `gitleaks`, `checkov`, `security-recon.mjs` | Confirm `.env.example` contains only placeholders before flagging. |
| 15 | **Payment, Coupon & Refund Abuse** | Trace price/discount calculation, coupon reuse, order ownership, idempotency, state transitions. | Manual payment flow trace | Never trust client-supplied prices/totals; never run real transactions. |
| 16 | **Payment Webhook Forgery** | Verify cryptographic signature check (raw body), replay/timestamp check, amount/currency match, idempotent fulfillment. | Manual webhook handler trace | Mark `NOT APPLICABLE` if no payment webhooks exist. |

## B. 20 General Application Security Checks (OWASP Top 10 / API Top 10)

1. SQL/NoSQL Injection (parameterized queries vs. string interpolation)
2. Cross-Site Scripting (XSS — reflected, stored, DOM `innerHTML`/`dangerouslySetInnerHTML`)
3. Cross-Site Request Forgery (CSRF — tokens, `SameSite`, origin checks)
4. Server-Side Request Forgery (SSRF — unvalidated URL fetch, metadata IP blocking)
5. Broken Access Control (missing auth/authz on routes, methods, GraphQL resolvers)
6. Insecure CORS (`*` with credentials, reflected `Origin` header)
7. Missing/Insecure HTTP Security Headers (CSP, HSTS, `X-Frame-Options`, `X-Content-Type-Options`)
8. Sensitive Information in Error Messages (stack traces, SQL errors, internal paths)
9. Insecure Cookies (`HttpOnly`, `Secure`, `SameSite`, domain/path scope)
10. JWT Validation Weaknesses (`alg: none`, weak secret, missing `exp`/`aud`/`iss`, unverified decode)
11. Insecure Session Management (predictable IDs, missing rotation on login, missing server-side invalidation)
12. Dependency Vulnerabilities (known CVEs in lockfiles)
13. Outdated / Unmaintained Packages
14. Insecure Database Permissions (over-privileged DB roles, missing TLS)
15. Missing HTTPS Enforcement
16. Insecure Logging (logging passwords, tokens, PII, raw headers)
17. Path Traversal (`path.join`/`open` with unsanitized user filenames)
18. Unsafe Deserialization (`pickle`, `yaml.load`, `unserialize`, `ObjectInputStream`)
19. Missing Input Validation (schema validation, type/length/range bounds)
20. Insecure Cryptography (ECB mode, static IV, weak PRNG `Math.random` for tokens, MD5/SHA1 for passwords)
