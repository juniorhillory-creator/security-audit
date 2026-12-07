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

### Classification Gate
- **`CONFIRMED`**: Reachable, exploitable (or clear secret/misconfig exposure), no sufficient mitigating control, verified in actual code/config.
- **`NEEDS_VALIDATION`**: Plausible weakness, but reachability, runtime config (e.g., WAF/DB/env), or external control could not be verified statically.
- **`REJECTED`**: Disproved (dead code, test fixture, sanitized upstream, false-positive regex match, or theoretical concern with no realistic path). *Do not report rejected items as vulnerabilities.*

---

## 2. Phase 7: Evidence-Based Risk Assessment

Separate four distinct dimensions for every finding:
1. **Technical Severity**: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL` (using CVSS 4.0 or explicitly labeled CVSS 3.1 when all required vector metrics are known).
2. **Business Risk**: Impact on revenue, customer trust, compliance, or availability in *this* project's context.
3. **Evidence Confidence**: `High` (verified end-to-end in code/output), `Medium` (strong static evidence, runtime config assumed), `Low` (`NEEDS_VALIDATION`).
4. **Remediation Priority**: `P0 (Immediate)` / `P1 (Before Deploy)` / `P2 (Short-Term)` / `P3 (Hardening)`.

### CVSS Rules (Strict)
- Use **CVSS 4.0** by default (or **CVSS 3.1** if explicitly labeled `CVSS 3.1`).
- Evaluate: Attack Vector (AV), Attack Complexity (AC), Attack Requirements (AT), Privileges Required (PR), User Interaction (UI), Vulnerable/Subsequent System Impact (VC/VI/VA, SC/SI/SA), plus Internet Exposure and Existing Controls.
- **Never invent CVSS scores or metrics.** If a metric (e.g., runtime exposure or deployment network boundary) is unknown, mark the CVSS score as `Unknown (missing <metric>)` and explain why.
- Never produce arbitrary "security percentage scores" (e.g., "82% secure").
