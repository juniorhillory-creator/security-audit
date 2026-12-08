# Independent Verification & Evidence-Based Risk Assessment

## 1. Phase 6: Independent Verification (Disproof Protocol)

Every candidate finding from recon, scanners, or specialist auditors MUST pass independent verification before entering the final report as confirmed. Act as a skeptical reviewer trying to **disprove** the finding.

For each candidate:
1. **Locate Exact Evidence**: Read the exact file, line range, and surrounding function. Never cite uninspected lines.
2. **Trace Reachability**: Can an attacker actually reach this code path? (Check routes, feature flags, dead code, test-only files.)
3. **Check Auth & Authz**: Does middleware, an API gateway, or a DB policy (e.g., RLS) already block unauthorized callers?
4. **Check Mitigating Controls**: Are inputs validated, parameterized, escaped, rate-limited, or sandboxed upstream/downstream?
5. **Identify Attacker Prerequisites**: What privileges, network position, or user interaction are required?
6. **Confirm Real Impact**: Does exploitation actually violate confidentiality, integrity, or availability? (A missing best-practice header or defense-in-depth suggestion is not an exploitable vulnerability unless paired with a concrete attack path.)

### Finding Verification Status (`verification_status`)
- **`CONFIRMED`**: Reachable, exploitable (or clear secret/misconfig exposure), no sufficient mitigating control, verified in actual code/config.
- **`NEEDS_VALIDATION`**: Plausible weakness, but reachability, runtime config (e.g., WAF/DB/env), or external control could not be verified statically.
- **`REJECTED`**: Disproved (dead code, test fixture, sanitized upstream, false-positive regex match, or theoretical concern with no realistic path). *Do not report rejected items as vulnerabilities.*

---

## 2. Phase 7: Centralized CVSS Calculation & Risk Scoring

All specialists must route findings through `scripts/cvss-engine.mjs` (validated against `references/cvss-finding.schema.json`). Never estimate CVSS scores manually or duplicate scoring logic in specialist files.

> **Library Selection Decision**: Evaluated `@pandatix/js-cvss` v0.4.4 (MIT; fails to import in Node.js v26 due to extensionless ESM exports), `cvss-calculator` v1.0.0 (MIT; lacks CVSS v4.0), and `ae-cvss-calculator` v1.0.13 (Apache-2.0, zero transitive dependencies, full FIRST CVSS v4.0 & v3.1 support). Selected `ae-cvss-calculator` wrapped by `scripts/cvss-engine.mjs` for strict Base-completeness, cross-version isolation, and evidence-justification checks.

### Scoring Status (`calculation_status`) — Separate from Finding Status
- **`CALCULATED`**: `CONFIRMED` finding with all required Base metrics `VERIFIED` and justified by evidence.
- **`PROVISIONAL`**: All required Base metrics present, but `verification_status` is `NEEDS_VALIDATION` or one or more metrics are `ASSUMED` (clearly labeled provisional; never presented as final).
- **`INCOMPLETE`**: Missing or `UNKNOWN` required Base metric(s) — even if `verification_status` is `CONFIRMED`. Never fabricate metrics to force a score.
- **`REJECTED`**: Finding is `REJECTED`; not scored.
- **`NON_CVSS`**: Policy/informational observation where CVSS does not apply.

### 7-Step Scoring Workflow
1. **Confirm Finding**: Set `CONFIRMED`, `NEEDS_VALIDATION`, or `REJECTED`.
2. **Trace Attack Scenario**: Determine reachability, auth, special conditions, user interaction, violated boundary, and affected systems—never score by title alone.
3. **Select Version-Specific Metrics**:
   - **CVSS v4.0 (Primary)**: Base (`AV, AC, AT, PR, UI, VC, VI, VA, SC, SI, SA`), optional Threat (`E`), Environmental (`CR, IR, AR, MAV..MSA`), and Supplemental (`S, AU, R, V, RE, U` — never alter numeric score). Use `CVSS-B`, `CVSS-BT`, `CVSS-BE`, `CVSS-BTE` nomenclature.
   - **CVSS v3.1 (Compatibility)**: Base (`AV, AC, PR, UI, S, C, I, A`), optional Temporal (`E, RL, RC`), Environmental (`CR, IR, AR, MAV..MA`). Never mix v3.1 and v4.0 metrics.
4. **Record Metric Evidence**: For each metric record `value`, `justification`, `evidence_references`, `component_affected`, and `assessment_source` (`VERIFIED`, `ASSUMED`, `UNKNOWN`, or `NOT_APPLICABLE`). Distinguish `UNKNOWN` (evidence missing) from `NOT_APPLICABLE` (optional metric inapplicable).
5. **Calculate via Engine**: Run `node "<skill_dir>/scripts/cvss-engine.mjs" --stdin` (or `--file`).
6. **Generate & Validate Vector**: Engine generates `CVSS:4.0/...` or `CVSS:3.1/...` matching the score.
7. **Validate Output**: Verify schema, official severity thresholds (`None` 0.0, `Low` 0.1–3.9, `Medium` 4.0–6.9, `High` 7.0–8.9, `Critical` 9.0–10.0), and evidence consistency.

### Independent Risk Dimensions
Keep **CVSS**, **Business Risk** (`business_risk`), **Evidence Confidence** (`HIGH` / `MEDIUM` / `LOW`), and **Remediation Priority** (`P0` / `P1` / `P2` / `P3`) strictly separate. Business risk and confidence must never alter CVSS metrics or scores.

---

## 3. Special Scoring Rules & Category-to-Metric Guidance

Never hardcode a single vector for a category; evaluate actual conditions and impacts per finding:

| Category Group | Key Metric Evaluation Focus | Special Rule |
|---|---|---|
| **Auth, Weak Passwords, Brute-Force, Lockout, Reset** | `AV`, `AC`, `AT`, `PR`, `UI`, `VC`/`VI`/`VA` | Distinguish enumeration (`VC:L`) vs. account takeover (`VC:H/VI:H`) vs. lockout DoS (`VA:L/H`). |
| **IDOR, Broken Access Control, Client-Side Bypass/PrivEsc** | `PR`, `VC`/`VI`, `SC`/`SI` | Check if unauthenticated (`PR:N`) vs. low-priv (`PR:L`), cross-tenant/admin impact (`SC`/`SI`). |
| **API Abuse, Rate Limiting (Cases 01–03), Resource Exhaustion** | `AV`, `PR`, `AT`, `VA`, `SA` | Do not auto-assign `VA:H` for every missing rate limiter; verify actual resource cost & disruption. |
| **AI/LLM, Prompt Injection, System Prompt & MCP Security** | `AV`, `UI`, `VC`/`VI`/`VA`, `SC`/`SI`/`SA` | Score demonstrated consequence (prompt leak vs. cross-user data vs. unauthorized tool RCE). |
| **Exposed Secrets, Staging, Config Files** | `AV`, `VC`, `SC`/`SI` | Verify if secret is real, active, and exposed; distinguish `SC`/`SI` on external systems. |
| **Injection (SQLi, XSS, CSRF, SSRF, Path Traversal, Deserialization)** | `AV`, `UI`, `VC`/`VI`/`VA`, `SC`/`SI` | Reflected XSS requires `UI:P/A` and often `SC`/`SI` (browser/victim session); SQLi/RCE checks host vs. DB boundary. |
| **CORS, Session/JWT, Crypto, File Uploads, Payments/Webhooks** | `AC`, `AT`, `UI`, `VI`, `SI` | Verify signature/replay checks, client-origin trust, and integrity impact on financial/auth state. |
| **Dependencies, Containers, K8s, IaC, DB Isolation** | `AV`, `AC`, `AT`, `PR`, `SC`/`SI`/`SA` | Distinguish upstream dependency CVSS from actual repo reachability; verify K8s/cloud blast radius. |
