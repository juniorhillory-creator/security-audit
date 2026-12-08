# Three-Tier API Resource Exhaustion & Layer 7 DoS Assessment

Evaluate API resource exhaustion and Layer 7 (Application Layer) denial-of-service risks across **any programming language, framework, hosting provider, or deployment architecture**.

**Mandatory Rule**: Detect the actual implementation first. Never assume Node.js, Express, Redis, or any specific infrastructure. Never treat the mere presence of a rate-limiting package or config file as proof of protection.

---

## 1. Stack-First Discovery

Before evaluating Cases 01–03, identify from actual code and configs:
- Language, web framework, and middleware/interceptor pipeline.
- Hosting model (single VM/container, multi-replica K8s/ECS, serverless/edge, PaaS).
- Proxy/load-balancer setup (Nginx, ALB, Cloudflare, Vercel, API Gateway) and client IP extraction.
- State store (in-memory, Redis, Memcached, DynamoDB, SQL, Upstash, etc.) or lack thereof.
- Public API endpoints vs. sensitive/expensive endpoints vs. identity/authentication endpoints.

---

## 2. CASE 01 — Per-IP Rate Limiting (Baseline Defense)

**Primary Objective**: Determine whether public-facing API endpoints have effective IP-based request limiting.

### What to Inspect
- Existence and actual registration of rate-limiting middleware, decorators, filters, or gateway rules.
- Which endpoints are covered (all public routes vs. selective routes; expensive endpoints vs. cheap health checks).
- Request thresholds, time windows, and whether limits are configurable per endpoint category.
- Throttling responses (`HTTP 429 Too Many Requests`) and retry headers (`Retry-After`, `RateLimit-*` / `X-RateLimit-*`).
- Client IP extraction behind proxies/load balancers (`X-Forwarded-For`, `Forwarded`, `CF-Connecting-IP`, `trust proxy`).
- Whether untrusted clients can spoof IP headers (e.g., wildcard `trust proxy: true` or blindly trusting `X-Forwarded-For`).
- IPv4 and IPv6 handling (e.g., `/64` subnet grouping vs. single `/128` address).

### Attack Scenarios to Assess
- Repeated requests from a single IP; automated scraping; excessive API polling.
- Accidental infinite client loops; repeated resource-intensive requests (search, exports, AI/LLM, PDF generation).
- Bypass via IP rotation/proxies; collateral blocking of legitimate users sharing a NAT/corporate IP.

### Measurements
1. Maximum permitted requests
2. Rate-limit time window
3. Enforcement consistency
4. Endpoint coverage
5. Client IP identification accuracy
6. Proxy trust configuration
7. Resource consumption before throttling
8. Potential false positives affecting legitimate users
9. Ease of bypass through IP rotation

### Expected Classification
- `PROTECTED`
- `PARTIALLY PROTECTED`
- `UNPROTECTED`
- `NEEDS REVIEW`
- `NOT TESTED`

---

## 3. CASE 02 — Distributed Rate Limiting (Scalability & Shared State)

**Primary Objective**: Determine whether rate limits remain effective when an application operates across multiple instances, containers, servers, or regions.

> **Architecture Note**: A single-server application does not automatically require Redis. Assess whether distributed enforcement is actually needed for the detected deployment architecture.

### What to Inspect
- In-memory counters vs. centralized state store (Redis or equivalent).
- Whether all relevant instances share the same rate-limit state.
- Atomic counter updates (e.g., Lua scripts, `INCR` + `EXPIRE` atomicity, atomic transactions) vs. non-atomic read-then-write race conditions.
- Algorithm used (fixed-window, sliding-window, token-bucket, leaky-bucket) and counter TTL/expiration behavior.
- Centralized store security (TLS, authentication, network isolation), capacity/eviction policy, and state loss on restart.

### Attack Scenarios to Assess
- Distributing requests across multiple app instances to multiply effective limits.
- Exploiting independent in-memory counters or fixed-window boundary bursts.
- Sending concurrent requests to trigger race conditions.
- Exploiting store failures or overloading the rate-limit store itself.

### Critical Failure-Mode Assessment (Store Unavailable)
Determine what happens when the centralized store becomes unreachable:
- **Fail-Open**: Requests proceed without distributed limits. Assess whether expensive/auth endpoints become exposed to exhaustion, and whether local fallback limits or upstream protections exist.
- **Fail-Closed**: Requests are rejected when state cannot be verified. Assess whether this causes unnecessary application-wide downtime, and whether health checks/critical operations are exempted or handled safely.

Do not automatically classify either strategy as universally correct. Recommend a failure policy based on endpoint sensitivity, availability requirements, and risk (e.g., fail-open with local fallback for low-risk reads; stricter fallback or fail-closed for high-cost/sensitive operations where appropriate).

### Measurements
1. Number of application instances
2. Rate-limit state-sharing mechanism
3. Counter consistency
4. Atomicity under concurrency
5. Distributed enforcement consistency
6. Store availability and failure behavior
7. Counter expiration behavior
8. Recovery after infrastructure failure
9. Potential performance bottlenecks
10. Security of the centralized store

### Expected Classification
- `DISTRIBUTED ENFORCEMENT VERIFIED`
- `LOCAL ENFORCEMENT ONLY`
- `DISTRIBUTED ENFORCEMENT INCOMPLETE`
- `CENTRALIZED STORE MISCONFIGURED`
- `NEEDS REVIEW`
- `NOT TESTED`

---

## 4. CASE 03 — Authentication Endpoint Hardening

**Primary Objective**: Determine whether authentication endpoints resist brute-force, credential stuffing, password spraying, and password-reset abuse.

### Endpoints to Discover
Inspect only the endpoints actually implemented by the project: login, registration, password-reset request, password-reset confirmation, OTP verification, MFA verification, account recovery, email verification, token refresh, and other sensitive identity routes.

### What to Inspect
- **A. Per-IP Restrictions**: Stricter limits than general API routes, brute-force/reset-flooding limits, proxy-derived IP accuracy.
- **B. Per-Account Restrictions**: Tracking failed attempts by account identifier, consistent identifier normalization (e.g., case-folding/trimming emails), defense against distributed attacks targeting one account, counter manipulation resistance.
- **C. Progressive Throttling**: Increasing delays/backoff on repeated failures, reasonable max backoff cap, counter reset on successful auth, cross-instance consistency, resistance to IP-rotation bypass.
- **D. Account-Lockout Safety**: Protection against attacker-induced lockout DoS on legitimate users, avoidance of permanent/excessively long lockouts, safe recovery paths, and account enumeration resistance.
- **E. Password-Reset Security**: Cryptographically unpredictable tokens, short expiration, single-use invalidation, request rate limiting, session invalidation on reset, uniform responses (no enumeration), and email/SMS abuse controls.

> **Important Security Requirement**: Do **not** recommend permanent account lockout as the default defense. Prefer a balanced combination of per-IP limits, per-account throttling, progressive delays, risk-based challenges, MFA, secure recovery, and monitoring/alerting so attackers cannot lock out legitimate users by submitting wrong passwords.

### Attack Scenarios to Assess
- Brute-force password guessing; credential stuffing; password spraying; distributed login attempts.
- Account lockout DoS; password-reset flooding; OTP guessing; account enumeration; token refresh abuse.

### Measurements
1. Login requests permitted per IP
2. Login attempts permitted per account
3. Password-reset requests permitted per IP and account
4. Progressive delay behavior
5. Maximum throttling duration
6. Distributed enforcement consistency
7. Account-lockout behavior
8. Account enumeration resistance
9. Reset-token expiration and reuse protection
10. OTP attempt limits, where applicable
11. Recovery availability
12. Potential email and SMS delivery abuse

### Expected Classification
- `STRONGLY PROTECTED`
- `PARTIALLY PROTECTED`
- `WEAKLY PROTECTED`
- `VULNERABLE`
- `NEEDS REVIEW`
- `NOT TESTED`

---

## 5. Combined Architectural Assessment & Upstream Protections

Combine Cases 01–03 into an overall assessment:

| Case | Security Objective | Important Weakness |
|---|---|---|
| Case 01 | Prevent basic single-source API abuse | IP rotation and shared NAT |
| Case 02 | Enforce consistent limits across multiple servers | Race conditions and store failure |
| Case 03 | Protect authentication and account integrity | Distributed credential attacks and lockout abuse |

- Identify which protection tier(s) are actually implemented and which weaknesses remain.
- **Never** assign a production-readiness level based solely on the existence of these three controls.

### Upstream Protection Assessment
Inspect whether upstream infrastructure configures and enables: WAF, CDN request filtering, edge rate limiting, bot detection, DDoS mitigation, API gateway restrictions, connection/request timeouts, request body-size limits, concurrency limits, DB connection pool limits, queue/worker limits, and monitoring/alerting. Never assume a hosting provider automatically supplies adequate app-layer protection.

---

## 6. Safe Testing Requirements

Default to static inspection and configuration analysis. For dynamic verification:
- Use **only** an authorized local or test environment with test accounts and non-production data.
- Use bounded request volumes; never generate uncontrolled traffic or run distributed attacks against production.
- Obtain explicit user approval before potentially disruptive tests.
- Verify: (1) requests within limit succeed, (2) requests exceeding limit are throttled (`429`), (3) distributed limits hold across instances if applicable, (4) auth throttling works across identity endpoints, (5) centralized-store failure matches documented fail-open/fail-closed policy, (6) legitimate users can recover from throttling/protection.
- If a test cannot be safely or reliably executed, mark it `NOT TESTED`.
