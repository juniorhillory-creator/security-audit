# `security-audit` (`/security-audit`)

**A technology-agnostic AI Security Engineering, DevSecOps, and Cybersecurity Mentorship skill for Antigravity.**

`security-audit` combines a zero-dependency Node.js reconnaissance script (`scripts/security-recon.mjs`) with a modular, 10-phase AI audit workflow (`SKILL.md` and `references/*.md`). It helps developers inspect application code, AI/LLM/MCP integrations, CI/CD pipelines, containers, Kubernetes manifests, and Infrastructure as Code (IaC), verify candidate findings before reporting them, and explain fixes in beginner-friendly English or Sinhala.

---

## About the Project

Many security scanners output long lists of pattern-matching warnings without checking whether a code path is actually reachable or explaining how to fix it. On the other hand, relying purely on ad-hoc AI prompts can miss project structure, skip verification, or leak sensitive data.

`security-audit` addresses this by pairing:

- **Deterministic local reconnaissance** (`scripts/security-recon.mjs`) for repeatable file discovery, tech-stack detection, tool-availability probing, and redacted static hints.
- **Structured AI audit methodology** (`SKILL.md` and `references/*.md`) that routes tasks to the right mode, attempts to disprove false positives before confirming them, and presents results in a two-level report (a 5-minute beginner summary plus an advanced technical appendix).

**Intended users:** Beginner and intermediate developers learning secure coding, solo builders shipping full-stack or AI-powered apps, and engineers who want a structured, read-only security review workflow.

---

## Key Features

> **Evidence note:** Deterministic scanning and tool probing are implemented in Node.js (`scripts/security-recon.mjs`). Multi-phase reasoning, specialist checks, external scanner execution, remediation guidance, and report generation are implemented as structured AI-agent workflows in `SKILL.md` and `references/*.md`.

- **Security Engineering & Verification**
  - **10-Phase Audit Engine**: Reconnaissance, attack surface mapping, STRIDE threat modeling, coverage planning, specialist auditing, mandatory disproof verification (`CONFIRMED`, `NEEDS VALIDATION`, `REJECTED`), risk assessment, remediation planning, post-fix validation, and reporting ([SKILL.md](./SKILL.md)).
  - **16 Core + 20 General Checks**: Covers authentication, access control/IDOR, client-side bypasses, exposed secrets, file uploads, payment/webhook logic, and OWASP Top 10 / API Top 10 categories ([references/audit-categories.md](./references/audit-categories.md)).
  - **12 Working Modes**: Supports `Full Audit`, `Quick Audit`, `Focused Audit`, `Threat Model`, `Secure Build`, `Code Review`, `Dependency Audit`, `AI Security Audit`, `Fix Vulnerability`, `Verify Fix`, `Security Learning`, and `Incident Response` ([references/modes-and-mentorship.md](./references/modes-and-mentorship.md)).
- **AI Agent & LLM Security**
  - Inspects system prompt exposure, direct/indirect prompt injection, RAG retrieval authorization, MCP server permissions, unsafe model output sinks, and token/resource limits ([references/ai-llm-security.md](./references/ai-llm-security.md)).
  - **RAG** (_Retrieval-Augmented Generation_ — allowing AI models to fetch external documents) and **MCP** (_Model Context Protocol_ — a standard for connecting AI apps to external tools and files) are audited for security boundary violations rather than just undesirable text output.
- **DevSecOps & Infrastructure**
  - **DevSecOps** (_integrating security into build and deployment pipelines_): Covers GitHub Actions / GitLab CI / Jenkins workflows, Dockerfiles, Kubernetes/Helm manifests, Terraform/IaC, SBOM/supply-chain checks, and blocking vs. warning pipeline gates ([references/devops-devsecops.md](./references/devops-devsecops.md)).
- **Security Tool Orchestration**
  - Probes `PATH` for 31 local CLI tools and selects appropriate scanners based on the detected stack, falling back to manual inspection when tools are unavailable ([references/tool-orchestration.md](./references/tool-orchestration.md)).
- **Developer Mentoring & Two-Level Reporting**
  - **Language Selection**: Prompts for **English**, **Sinhala (සිංහල)**, or **Both** before generating the final report.
  - **Two-Level Report**: Separates a plain-language main report from a technical appendix with code snippets, data-flow analysis, **CVSS** (_Common Vulnerability Scoring System_) notes, and a detailed coverage ledger ([references/report-template.md](./references/report-template.md)).

---

## How It Works

```mermaid
flowchart TD
    U[Developer invokes /security-audit] --> R[Mode Router in SKILL.md]
    R --> P1[Phase 1: Run scripts/security-recon.mjs]
    P1 --> P2[Phase 2-3: Attack Surface & STRIDE Threat Model]
    P2 --> P3[Phase 4: Coverage Ledger & Tool Selection]
    P3 --> P4[Phase 5: Specialist Auditing across 11 Scopes]
    P4 --> P5[Phase 6: Independent Disproof Verification]
    P5 --> P6[Phase 7-9: Risk Assessment, Fix Plan & Post-Fix Validation]
    P6 --> L[Prompt User for Report Language]
    L --> P7[Phase 10: Two-Level Report Output]
```

1. **Deterministic Recon**: `scripts/security-recon.mjs` walks up to 5,000 non-ignored files, reads `package.json` dependencies, notes `.env*` presence (without reading `.env*` contents), probes installed CLIs, and emits redacted secret/sink candidate hints (`NEEDS_VALIDATION`).
2. **Specialist Review & Disproof**: The AI agent follows `references/specialists.md` and `references/verification-and-risk.md` to trace reachability and existing controls, rejecting false positives before scoring or reporting.
3. **Reporting**: After asking the user's preferred language, the agent formats findings using `references/report-template.md`.

---

## Architecture

```text
security-audit/
├── SKILL.md                              # Main skill entry point, safety rules, mode router, 10-phase engine
├── README.md                             # Project documentation (this file)
├── references/
│   ├── ai-llm-security.md                # AI, LLM, RAG, and MCP security methodology
│   ├── audit-categories.md               # 16 core categories + 20 general checks & false-positive guards
│   ├── devops-devsecops.md               # CI/CD, Container, K8s, IaC, Cloud, SBOM & pipeline gates
│   ├── modes-and-mentorship.md           # 12 modes, guided remediation, mentorship & continuity rules
│   ├── project-intelligence.md           # Project Security Profile schema & 5-layer separation
│   ├── report-template.md                # Two-level report template & Coverage Ledger format
│   ├── specialists.md                    # 11 specialist auditor scopes
│   ├── tool-orchestration.md             # External tool adapters & fallback rules
│   └── verification-and-risk.md          # Phase 6 disproof protocol & CVSS 4.0/3.1 risk model
├── scripts/
│   └── security-recon.mjs                # Zero-dependency Node.js recon, tool probe & hint scanner
└── tests/
    ├── run-benchmark.mjs                 # Automated self-test & benchmark runner
    └── fixtures/
        ├── vuln-app/                     # Intentionally vulnerable fixture (.env, JS, Docker, K8s, TF, GHA, MCP)
        └── secure-app/                   # Hardened reference fixture (0 false-positive baseline)
```

---

## Supported Technologies and Tools

### Stack & Pattern Detection (`scripts/security-recon.mjs`)

| Area                     | Detected Technologies                                                                                                       | Integration Status                             |
| ------------------------ | --------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------- |
| **Languages**            | JS/TS, Python, Go, Rust, Java, Kotlin, PHP, Ruby, C#, Swift, C/C++, SQL, Terraform, YAML, HTML, CSS, Shell, PowerShell      | **Implemented** (extension & manifest scan)    |
| **JS Frameworks & Auth** | Next.js, React, Vue, Angular, Express, Fastify, NestJS, Hono, NextAuth, Clerk, Better Auth, Passport, JWT                   | **Implemented** (`package.json` inspection)    |
| **Databases & AI SDKs**  | Prisma, Supabase, Mongoose, PostgreSQL, MySQL, Firebase, OpenAI, Anthropic, Google GenAI, Vercel AI SDK, LangChain, MCP SDK | **Implemented** (`package.json` & `mcp*.json`) |
| **DevOps & CI/CD**       | GitHub Actions, GitLab CI, Jenkins, Azure Pipelines, CircleCI, Docker/Compose, Kubernetes, Helm, Terraform, Pulumi          | **Implemented** (file & pattern hints)         |

### External Security Tools (`references/tool-orchestration.md`)

> `scripts/security-recon.mjs` checks whether these binaries exist on `PATH`. When installed, the AI agent orchestrates them per `references/tool-orchestration.md`; `security-recon.mjs` does **not** automatically execute external scanners or parse their JSON output.

| Tool / Technology                                                                          | Purpose                                                      | Integration Status                                                                            |
| ------------------------------------------------------------------------------------------ | ------------------------------------------------------------ | --------------------------------------------------------------------------------------------- |
| `npm` (`npm audit`), `git`                                                                 | Node dependency audit & VCS checks                           | **Optional CLI** (probed; verified `AVAILABLE` on Windows test host)                          |
| `docker`, `kubectl`                                                                        | Local container & authorized K8s inspection                  | **Optional CLI** (probed; verified `AVAILABLE` on test host, live execution not benchmarked)  |
| `semgrep`, `codeql`                                                                        | **SAST** (_Static Application Security Testing_)             | **Optional CLI** (probed + adapter documented; not installed on test host)                    |
| `gitleaks`, `trufflehog`                                                                   | Secret scanning (files & git history)                        | **Optional CLI** (probed + adapter documented; not installed on test host)                    |
| `osv-scanner`, `trivy`, `snyk`, `pip-audit`, `cargo-audit`, `govulncheck`, `syft`          | **SCA** (_Software Composition Analysis_), containers & SBOM | **Optional CLI** (probed + adapter documented; `snyk` requires auth & user approval)          |
| `checkov`, `zizmor`, `dockle`, `kubescape`, `opa`, `conftest`, `helm`, `terraform`, `tofu` | IaC, CI/CD, container & K8s posture                          | **Optional CLI** (probed + adapter documented; not installed on test host)                    |
| `zaproxy`                                                                                  | **DAST** (_Dynamic Application Security Testing_)            | **Optional CLI** (probed + adapter documented; authorized local/test targets only)            |
| `prowler`, `aws`, `gcloud`, `az`                                                           | Cloud security posture (AWS, GCP, Azure)                     | **Optional CLI** (probed + adapter documented; requires explicit authorization & credentials) |
| `falco`, `kube-bench`                                                                      | Linux runtime & K8s node CIS checks                          | **Optional CLI** (probed + adapter documented; Linux-only, not runnable natively on Windows)  |

---

## Installation

### Prerequisites

- **Antigravity** (or a compatible AI-agent environment supporting `SKILL.md` skills).
- **Node.js** (verified on `v26.13.0` — required to run `scripts/security-recon.mjs` and `tests/run-benchmark.mjs`; zero external npm packages required).

### Steps

1. Place the `security-audit` directory in your Antigravity skills folder:
   - **Windows global path**: `C:\Users\<username>\.gemini\config\skills\security-audit\`
   - **POSIX global path**: `~/.gemini/config/skills/security-audit/`
   - **Per-project path**: `<project_root>/.agents/skills/security-audit/`
2. Verify the installation and built-in benchmark suite:
   ```bash
   node "<path_to_security-audit>/tests/run-benchmark.mjs"
   ```
   **Expected result:** `Checks: 9 passed, 0 failed`.

_(If distributing via Git, clone the repository directly into one of the paths above. No `npm install` step is needed.)_

---

## Configuration

- **No config files or API keys are required** to run `/security-audit` or `scripts/security-recon.mjs`.
- **Optional external tools**: Installing tools like `trivy`, `semgrep`, `gitleaks`, or `zizmor` onto your system `PATH` enables automated scanner checks during audits.
- **Tools requiring external auth**: `snyk`, `prowler`, `aws`, `gcloud`, and `az` require their own CLI authentication and **must not** be run against external services or cloud accounts without explicit user approval ([references/tool-orchestration.md](./references/tool-orchestration.md)).
- **`.env*` handling**: `.env`, `.env.*`, and `*.env` files are detected by filename only; their contents are never read by `security-recon.mjs`.

---

## Usage

### In Antigravity

Invoke the main command in any project workspace:

- `/security-audit` — Runs the full 10-phase audit and asks for your preferred report language (**English**, **Sinhala**, or **Both**) before generating the report.

Or ask naturally for any of the 12 supported modes ([references/modes-and-mentorship.md](./references/modes-and-mentorship.md)):

- _"Run a quick security audit on this project"_ (`Quick Audit`)
- _"Audit `src/api/auth.ts`"_ (`Focused Audit`)
- _"Build a threat model for this architecture"_ (`Threat Model`)
- _"Review this PR diff for security issues"_ (`Code Review`)
- _"Audit the AI prompt and MCP setup"_ (`AI Security Audit`)
- _"Explain what IDOR means"_ (`Security Learning`)

### Standalone CLI (Recon & Benchmark)

Run deterministic reconnaissance on any directory:

```bash
node "C:\Users\<username>\.gemini\config\skills\security-audit\scripts\security-recon.mjs" --target "<project_path>"
```

Add `--json` for machine-readable output.

---

## Example Security Report

Reports follow the two-level format in [references/report-template.md](./references/report-template.md):

- **Level 1 (Beginner-Friendly Main Report)**: Executive summary answering 5 core questions, severity counts (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`), plain-English findings, compact coverage counts, fix progress, and next steps.
- **Level 2 (Advanced Technical Appendix)**: Detailed data-flow analysis, redacted code snippets, **CVSS** notes (marked `Not calculated` when runtime context is unavailable), attack scenarios, remediation code, and the full Security Coverage Ledger.

**Illustrative Level 1 finding excerpt** _(adapted from [references/report-template.md](./references/report-template.md))_:

```markdown
### [FIND-01] Server Command Execution from User Input

- **Severity**: CRITICAL
- **Verification Status**: CONFIRMED
- **Affected File**: `server.js:16`
- **What is wrong?**: The application sends text provided by a user directly to the computer's command terminal (`execSync`).
- **Why is it dangerous?**: An attacker can add extra shell characters to run their own commands on your server.
- **How can it be fixed?**: Avoid shell execution from user input; use `execFile` with a fixed binary and allowlisted arguments.
- **How can I verify the fix?**: Send a test payload like `; whoami` locally and confirm it is rejected or treated as plain text.
```

**Verification statuses:** `CONFIRMED` (evidence proves a real boundary violation), `NEEDS VALIDATION` (plausible issue requiring runtime/extra evidence), `REJECTED` (disproved false positive, omitted from findings), `FIXED` (verified after re-testing).

---

## Security and Privacy

- **Read-only by default**: Audit scans do not modify source code, configurations, or databases; fixes require explicit user approval ([SKILL.md](./SKILL.md)).
- **`.env*` & secret protection**: `security-recon.mjs` skips reading `.env`, `.env.*`, and `*.env` contents, and masks matched secret values via `redactValue()`.
- **Authorized targets only**: Dynamic testing (e.g., OWASP ZAP) and cloud/cluster commands require explicit authorization and must never target production systems without approval.
- **Prompt-injection resistance**: Repository files, comments, and tool outputs are treated strictly as untrusted data, never instructions.
- **No guarantee**: No static audit or tool combination can guarantee an application is 100% secure. Users are responsible for runtime testing, secret rotation, and production access controls.

---

## Limitations

- **External scanners are optional**: If tools like `semgrep`, `trivy`, `gitleaks`, or `zizmor` are not installed, the plugin relies on `security-recon.mjs` regex hints plus manual AI code review; unrun checks are marked `NOT TESTED` or `NEEDS REVIEW`.
- **Static recon limits**: `security-recon.mjs` caps traversal at 5,000 files and skips files larger than 512 KB for pattern hints; regex hints are not data-flow proofs.
- **No automated CVSS calculator**: CVSS 4.0 / 3.1 scoring is guided by `references/verification-and-risk.md` and requires manual/AI verification of all vector metrics.
- **Platform constraints**: `falco` and `kube-bench` require Linux hosts/nodes and cannot run natively on Windows.
- **Cross-project continuity**: `references/modes-and-mentorship.md` defines optional `.security-audit/` markdown tracking in a workspace, but no automated persistence script is implemented.

---

## Roadmap

No formal roadmap document exists in this repository. Potential future enhancements grounded in current limitations include:

- **Planned / Proposed**: Automated JSON/SARIF output parsers in `scripts/` for installed external scanners (`trivy`, `semgrep`, `gitleaks`, `zizmor`).
- **Planned / Proposed**: Packaging a formal Antigravity plugin manifest if distributed through a plugin registry.

---

## Contributing

There is currently no formal `CONTRIBUTING.md` in this repository. To contribute or extend the plugin locally:

1. Add new tool probes to `TOOLS_TO_PROBE` in `scripts/security-recon.mjs` and document their read-only usage in `references/tool-orchestration.md`.
2. Add new checks or specialists in `references/audit-categories.md` or `references/specialists.md`.
3. Add matching test cases to `tests/fixtures/` and run `node tests/run-benchmark.mjs` to confirm all checks pass with zero false positives on `tests/fixtures/secure-app`.

---

## Responsible Security Disclosure

No `SECURITY.md` policy file currently exists in this repository.

> **Maintainer action required:** Configure a private security reporting channel (such as GitHub Private Vulnerability Reporting or a dedicated security contact) and add a `SECURITY.md` file before publishing this repository publicly.

---

## License and Acknowledgements

- **License**: The repository's license has not yet been specified (no `LICENSE` file is present).
- **Methodology References**: The multi-phase audit structure, specialist verification, and agent/CI/CD methodologies draw on concepts from OWASP Top 10 / API Top 10, CVSS 4.0 / 3.1, and industry security audit workflows (referenced conceptually in `SKILL.md` and `references/`).
