# Security Audit Report Template (Two-Level Structure)

Use this format for `/security-audit` reports. Keep Markdown clean and PDF-readable: use short paragraphs, compact tables, **relative project file paths** (`src/server.js:12`), and **never use absolute local `file://` URLs**. Never invent file paths, line numbers, CVSS scores, or test results, and never include any environment variable name or value from `.env*` files.

**Language & Readability Rule**: Write in the user's selected language (**English**, **Sinhala (සිංහල)**, or **Both**) using natural, everyday phrasing a beginner can read in ~5 minutes. Explain unfamiliar security terms simply, while keeping standard technical terms (`SQL Injection`, `IDOR`, `XSS`, `JWT`, `CORS`, `RLS`, `CVSS`, `CONFIRMED`, `NEEDS VALIDATION`, `FIXED`, `PASS`/`FAIL`) in English.

---

```markdown
# Application Security Audit Report

---
# Level 1: Beginner-Friendly Main Report

## 1. Project Security Summary
- **Project**: ...
- **Technologies Discovered**: ...
- **What Was Inspected**: *(1–2 sentences on files, configs, and components reviewed)*
- **Most Important Security Problems**: *(1–2 sentences highlighting top verified risks)*
- **Deployment Readiness**: *(Ready / Not Ready / Conditional — consistent with verified findings and limitations; never claim 100% secure or label every issue a blocker)*
- **What to Fix First**: *(Top 1–2 actionable priorities)*
- **What Could Not Be Tested**: *(Unavailable tools, runtime/cloud boundaries, or out-of-scope areas)*

| Severity | Meaning | Count |
|---|---|---|
| CRITICAL | Immediate security attention required | 0 |
| HIGH | Must be fixed before deployment or as soon as possible | 0 |
| MEDIUM | Should be fixed in the planned remediation cycle | 0 |
| LOW | Recommended security improvement | 0 |
| INFORMATIONAL | Useful security observation | 0 |

## 2. What Was Checked
- **Files & Components Inspected**: *(Relative paths/folders)*
- **Tools Executed**: *(Only tools that actually ran)*
- **Tools Unavailable**: *(Uninstalled tools and what could not be automated)*
- **Testing Environment**: *(e.g., Read-only static code & configuration audit)*

## 3. Security Problems Found
*(Include only `CONFIRMED`, `NEEDS VALIDATION`, and `FIXED` findings. Omit `REJECTED` false positives. Do not repeat the full technical appendix here; add a short analogy only when it genuinely helps understanding.)*

### [FINDING-ID] Vulnerability Name
- **Severity**: CRITICAL / HIGH / MEDIUM / LOW / INFORMATIONAL
- **Verification Status**: CONFIRMED / NEEDS VALIDATION / FIXED
- **Affected File**: `relative/path/to/file.ext:line`
- **What is wrong?**: *(Plain, everyday explanation of the mistake in this project)*
- **Why is it dangerous?**: *(Real-world impact without exaggeration)*
- **How can it be fixed?**: *(Clear, practical action step)*
- **How can I verify the fix?**: *(Simple check or test to confirm it works)*

## 4. Audit Coverage
*(Only mark `PASS` when the required validation was actually performed and succeeded. Never mark an unavailable tool's check as `PASS`.)*

- **Checks Passed**: X
- **Vulnerabilities Detected**: X
- **Checks Needing Review**: X
- **Checks Not Tested**: X
- **Checks Not Applicable**: X

## 5. Fix Progress
- **Fixed (Verified)**: ...
- **Partially Fixed**: ...
- **Not Fixed**: ...
- **Awaiting Verification**: ...

## 6. Remaining Risks and Next Steps
- **Remaining Vulnerabilities**: ...
- **Unverified Assumptions**: ...
- **Recommended Next Steps**: ...

## 7. API Resource Exhaustion & Rate-Limiting Assessment
*(Include whenever the project exposes HTTP/API or authentication endpoints; keep explanations beginner-friendly and verify effectiveness rather than just package presence.)*

- **Detected Deployment Architecture**: *(Single-instance vs. multi-instance/serverless, proxy/LB, state store)*
- **Case 01 — Per-IP Rate Limiting**: *(Classification: `PROTECTED` / `PARTIALLY PROTECTED` / `UNPROTECTED` / `NEEDS REVIEW` / `NOT TESTED` + key measurements & proxy/IP findings)*
- **Case 02 — Distributed Rate Limiting**: *(Classification: `DISTRIBUTED ENFORCEMENT VERIFIED` / `LOCAL ENFORCEMENT ONLY` / `DISTRIBUTED ENFORCEMENT INCOMPLETE` / `CENTRALIZED STORE MISCONFIGURED` / `NEEDS REVIEW` / `NOT TESTED` + fail-open/fail-closed assessment)*
- **Case 03 — Authentication Endpoint Hardening**: *(Classification: `STRONGLY PROTECTED` / `PARTIALLY PROTECTED` / `WEAKLY PROTECTED` / `VULNERABLE` / `NEEDS REVIEW` / `NOT TESTED` + per-IP, per-account, progressive throttling, lockout safety, reset security)*
- **Actual Rate-Limiting Implementation & Upstream Protections**: *(Middleware/gateway/WAF/CDN/timeouts/body limits)*
- **Control Provenance Breakdown**:
  - *In Source Code*: ...
  - *Configured in Infrastructure*: ...
  - *Dynamically Verified*: ...
  - *Untested (`NOT TESTED`)*: ...
- **Identified Weaknesses, Evidence & Affected Files**: *(Relative paths + line numbers)*
- **Risk & Business Impact**: ...
- **Recommended Improvements**: ...
- **Tests Performed & Unverified Assumptions**: ...
- **Production-Readiness Gaps**: ...

| Case | Security Objective | Tier Status | Remaining Weakness |
|---|---|---|---|
| Case 01 | Prevent basic single-source API abuse | ... | ... |
| Case 02 | Enforce consistent limits across multiple servers | ... | ... |
| Case 03 | Protect authentication and account integrity | ... | ... |

---
# Level 2: Advanced Technical Appendix

## A. Detailed Finding Evidence & Remediation
*(For each finding from Section 3, preserve full engineering evidence without duplicating Level 1 prose.)*

### [FINDING-ID] Vulnerability Name
- **Affected Component & Location**: `component` (`relative/path:line`)
- **Verification Status**: `CONFIRMED` / `NEEDS_VALIDATION` / `REJECTED` | **Scoring Status**: `CALCULATED` / `PROVISIONAL` / `INCOMPLETE` / `NON_CVSS`
- **CVSS**: Version (`4.0` / `3.1`) | Type (`CVSS-B` / `CVSS-BT` / `CVSS-BE` / `CVSS-BTE` / `BASE`) | Score (`X.X` or `null`) | Severity (`Critical` / `High` / `Medium` / `Low` / `None`)
- **Vector**: `CVSS:4.0/...` *(generated & validated by `scripts/cvss-engine.mjs`; omit or mark `N/A` if `INCOMPLETE`/`NON_CVSS`)*
- **Metric Breakdown & Justifications**: *(List each Base/Threat/Env metric, value, `VERIFIED`/`ASSUMED`/`UNKNOWN`/`NOT_APPLICABLE` source, affected component, and evidence)*
- **Independent Risk Dimensions**: Evidence Confidence (`HIGH`/`MEDIUM`/`LOW`) | Business Risk (`...`) | Remediation Priority (`P0`/`P1`/`P2`/`P3`)
- **Technical & Data-Flow Analysis**: *(Source -> path -> sink, reachability, attacker privileges, and existing controls)*
- **Existing Code** *(secrets redacted, `.env*` variables excluded)*:
  ```text
  relative/path:line -> snippet
  ```
- **Attack Scenario & Technical/Business Impact**: *(Realistic, authorized educational scenario + technical & business impact)*
- **Tool Outputs & Evidence References**: *(Relevant scanner/recon/engine evidence)*
- **Full Remediation Example**: *(Idiomatic secure code for the detected stack)*
- **Verification Procedure & Post-Fix Status**: *(Exact command, test, or inspection steps + `FIXED` / `NOT FIXED` / `AWAITING VERIFICATION`)*

## B. Detailed Security Coverage Ledger

| Check ID | Category | Component | Methodology | Tool | Status | Evidence | Limitations |
|---|---|---|---|---|---|---|---|
| CORE-01 | Default Credentials & Weak Auth | ... | ... | ... | PASS / FAIL / NEEDS REVIEW / NOT TESTED / NOT APPLICABLE | ... | ... |
| API-RL-01 | Case 01: Per-IP Rate Limiting | ... | ... | ... | PASS / FAIL / NEEDS REVIEW / NOT TESTED / NOT APPLICABLE | ... | ... |
| API-RL-02 | Case 02: Distributed Rate Limiting | ... | ... | ... | PASS / FAIL / NEEDS REVIEW / NOT TESTED / NOT APPLICABLE | ... | ... |
| API-RL-03 | Case 03: Auth Endpoint Hardening | ... | ... | ... | PASS / FAIL / NEEDS REVIEW / NOT TESTED / NOT APPLICABLE | ... | ... |
| API-UPSTREAM | Upstream WAF/CDN/Timeout/Body Limits | ... | ... | ... | PASS / FAIL / NEEDS REVIEW / NOT TESTED / NOT APPLICABLE | ... | ... |
```
