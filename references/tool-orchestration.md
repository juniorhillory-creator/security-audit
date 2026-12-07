# Security Tool Orchestration Layer

Act as an intelligent coordinator: select the right tool for the detected stack and security question. Never claim a tool ran or is integrated if it is unavailable, and never run duplicate scans that add no coverage.

## 1. Availability & Fallback Rules

1. Run `security-recon.mjs` (or check `where.exe`/`which`) to verify which tools are actually installed.
2. If a tool is **unavailable**:
   - Report it as `UNAVAILABLE` in **Audit Scope**.
   - State which checks are affected.
   - Use an available alternative (e.g., `npm audit` or manual manifest review when `osv-scanner`/`trivy` is missing) or perform targeted manual code inspection.
   - Mark any uncovered portion in the Coverage Ledger as `NOT TESTED` or `NEEDS REVIEW` (never `PASS`).
3. **Data Privacy**: Before running any tool that sends code, manifests, or telemetry to an external cloud service (e.g., `snyk`), explain what is transmitted and obtain explicit user approval.

## 2. Tool Adapters

| Tool | Purpose | Availability Check | Supported Stacks | Execution Method (Read-Only) | Evidence & Limitations |
|---|---|---|---|---|---|
| **Semgrep** | Rule-based SAST | `semgrep --version` | JS/TS, Python, Go, Java, PHP, Ruby, Rust, C/C++, IaC | `semgrep scan --config auto --json --quiet <dir>` | High-signal pattern + intra-file taint; may miss cross-service authz logic. |
| **CodeQL** | Deep data-flow SAST | `codeql version` | JS/TS, Python, Go, Java, C/C++, C#, Ruby, Swift | `codeql database create` + `analyze --format=sarif-latest` | Strong inter-procedural taint; requires buildable DB and higher setup time. |
| **Gitleaks** | Secret detection (files + git history) | `gitleaks version` | Any repo | `gitleaks detect --source <dir> --no-banner --redact` | Always pass `--redact`. Check `.git` history only within authorized workspace. |
| **TruffleHog** | Secret detection & verification | `trufflehog --version` | Any repo | `trufflehog filesystem <dir> --no-verification` | Keep `--no-verification` by default to avoid outbound API calls unless authorized. |
| **OSV-Scanner** | Dependency vulnerabilities (OSV DB) | `osv-scanner --version` | Lockfiles (`package-lock.json`, `Cargo.lock`, `go.sum`, `poetry.lock`, etc.) | `osv-scanner scan -r <dir> --format json` | Accurate lockfile matching; requires network to query OSV API. |
| **Trivy** | SCA, Container, IaC, Secrets | `trivy --version` | Containers, K8s, Terraform, lockfiles | `trivy fs --scanners vuln,misconfig,secret --format json <dir>` | Broad coverage; check DB freshness. |
| **Snyk** | SCA & Agent/MCP Scan | `snyk --version` | Multi-language + AI/MCP configs | `snyk test --json` (requires auth & approval) | Requires Snyk account/token and sends dependency metadata externally. |
| **Checkov** | IaC misconfiguration | `checkov --version` | Terraform, CloudFormation, K8s, Dockerfile, GitHub Actions | `checkov -d <dir> --output json --quiet` | Static IaC checks; does not inspect live cloud state. |
| **OWASP ZAP** | Dynamic Web/API testing (DAST) | `zap.sh -version` / `zap.bat` | Any running HTTP/API target | Baseline/API scan **only against explicitly authorized local/test URL** | Never run against production without explicit written authorization. |
| **Ecosystem Native** | Package-manager SCA | `npm --version`, `pip-audit`, `cargo-audit`, `govulncheck` | Node, Python, Rust, Go | `npm audit --json`, `pip-audit -f json`, `cargo audit --json`, `govulncheck ./...` | Built-in or lightweight; `npm audit` requires lockfile and registry access. |
| **Syft** | SBOM generation | `syft version` | Containers, filesystems, lockfiles | `syft dir:<dir> -o cyclonedx-json` | Generates SBOM inventory; pair with `trivy`/`osv-scanner` for CVEs. |
| **zizmor** | GitHub Actions SAST | `zizmor --version` | `.github/workflows/*.yml` | `zizmor <dir> --format json` | High-signal GHA trigger, injection, and pinning checks. |
| **Dockle** | Container image linter | `dockle --version` | OCI/Docker images | `dockle --exit-code 0 <image>` | Checks CIS Docker benchmarks; requires built image / Docker daemon. |
| **Kubescape** | K8s posture & RBAC | `kubescape version` | K8s YAML, Helm, live cluster | `kubescape scan <dir> --format json` | Offline manifest scan safe by default; cluster scan needs explicit auth. |
| **kube-bench** | K8s node CIS benchmark | `kube-bench version` | Linux K8s nodes | `kube-bench run --json` | Linux-only node check; not applicable on Windows hosts. |
| **OPA / Conftest** | Policy-as-Code (Rego) | `opa version` / `conftest --version` | Terraform, K8s, Dockerfile, JSON/YAML | `conftest test <file> -p <policy>` | Requires Rego policies; skip if no policy bundle exists. |
| **Prowler** | Cloud security posture | `prowler -v` | AWS, Azure, GCP, M365 | `prowler <provider> --read-only` (authorized only) | Requires explicit user authorization and read-only cloud credentials. |
| **Falco** | Runtime syscall/eBPF | `falco --version` | Linux hosts / K8s nodes | Read-only log/rule review | Linux kernel runtime tool; not runnable natively on Windows. |

## 3. Intelligent Tool Selection Matrix

- **Hardcoded secrets / `.env` / git leaks** -> `gitleaks --redact` (fallback: `trufflehog --no-verification` -> `security-recon.mjs` + manual grep).
- **Insecure code patterns (XSS, SQLi, SSRF)** -> `semgrep` (fallback: `codeql` if DB exists -> targeted manual sink-to-source tracing).
- **Third-party dependency CVEs & SBOM** -> `osv-scanner` or `trivy fs` + `syft` (fallback: `npm audit` / `pip-audit` / `cargo-audit` / `govulncheck`).
- **CI/CD workflows (GitHub Actions, etc.)** -> `zizmor` + `gitleaks` (fallback: `security-recon.mjs` + [devops-devsecops.md](./devops-devsecops.md)).
- **Dockerfiles / Containers / K8s / IaC** -> `trivy config` or `checkov` / `kubescape` / `dockle` / `conftest` (fallback: manual inspection via [devops-devsecops.md](./devops-devsecops.md)).
- **Authorized Cloud Posture** -> `prowler` (only with explicit authorization; never auto-run).
- **AI Agents / MCP configs / Skills** -> `snyk` agent scan if available & authorized (fallback: manual audit using [ai-llm-security.md](./ai-llm-security.md)).
- **Live web app / API** -> `OWASP ZAP` baseline **only** on authorized local/staging target (fallback: static route/middleware inspection).
