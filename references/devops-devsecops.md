# Universal DevOps & DevSecOps Engineering

Integrate DevOps/DevSecOps checks into the 10-Phase Audit Engine without duplicating appsec checks. Apply Phase 6 independent verification to every finding.

## 1. DevOps Project Discovery

`security-recon.mjs` detects CI/CD workflows, Dockerfiles/Compose, Kubernetes/Helm, IaC (`*.tf`, `Pulumi.yaml`, CloudFormation), and monitoring configs. For unfamiliar DevOps tools, inspect local configs/manifests, trace build/deploy trust boundaries, and state what cannot be verified without live cluster/cloud access.

## 2. CI/CD Security Engineering (GitHub Actions, GitLab CI, Jenkins, etc.)

- **Triggers & Untrusted PRs**: Flag `pull_request_target` or `workflow_run` checking out PR head code with secrets/write access.
- **Permissions**: Flag `permissions: write-all` or missing least-privilege `permissions:` block.
- **Pinning & Supply Chain**: Flag third-party actions/orbs/plugins pinned to mutable tags (`@v3`, `@main`) instead of full commit SHAs; prefer `zizmor` when available.
- **Script Injection**: Trace `${{ github.event.* }}` or PR titles/bodies/branches interpolated directly into `run:` shell commands.
- **Credentials, Artifacts & Approval**: Check exposed secrets in logs/artifacts, missing environment protection/manual approval gates for prod deployments, and OIDC vs. static long-lived cloud keys.

## 3. Container & Kubernetes Security

- **Docker / Compose**: Flag `USER root` (or missing non-root `USER`), `privileged: true`, `:latest` or unpinned base images, unnecessary Linux capabilities (`SYS_ADMIN`, `NET_ADMIN`), secrets in `ENV`/`ARG` layers, and `0.0.0.0` host port bindings.
- **Kubernetes & Helm**: Inspect Deployments/Pods/RBAC/NetworkPolicies/Secrets for `privileged: true`, `allowPrivilegeEscalation: true`, missing `runAsNonRoot: true`, missing `readOnlyRootFilesystem`, missing `resources.limits`, wildcard RBAC (`verbs: ["*"]`, `resources: ["*"]`), missing `NetworkPolicy` isolation, and unencrypted `Secret` manifests in git.

## 4. Infrastructure as Code (Terraform, OpenTofu, CloudFormation, Pulumi)

- Detect `0.0.0.0/0` or `::/0` ingress on sensitive ports (SSH/RDP/DB), wildcard IAM (`Action: "*"`, `Resource: "*"`), public storage buckets/ACLs, unencrypted disks/buckets/DBs, hardcoded credentials, missing audit/access logging, and insecure defaults.

## 5. Cloud Security (AWS, Azure, GCP) — Strict Authorization Gate

- **Never access live cloud accounts or modify cloud resources without explicit user authorization.**
- When authorized (read-only by default via `prowler` or cloud CLIs): inspect IAM least privilege & escalation paths, network exposure, storage permissions, encryption at rest/in transit, logging/monitoring, secret management, public exposure, and configuration drift.

## 6. Supply Chain Security & SBOM

- Coordinate `syft` (SBOM generation), `trivy` / `osv-scanner` / `snyk` (CVE/SCA), and lockfile integrity checks.
- Assess dependency confusion (unscoped internal package names without private registry scoping in `.npmrc`/`pip.conf`), build provenance, and artifact checksum/signature verification.

## 7. DevOps Monitoring & Incident Response

- Support read-only log analysis, suspicious deployment triage, config drift detection, containment recommendations, and recovery planning.
- **Never** automatically restart services, delete resources, rotate credentials, or mutate production systems—require explicit authorization for any disruptive action.

## 8. DevSecOps Pipeline Integration

Recommend platform-appropriate gates distinguishing **Blocking** (confirmed secrets, critical CVEs with fix, `privileged: true`, public admin ports, `pull_request_target` RCE) from **Warning** (medium CVEs, missing resource limits, unpinned non-critical tags) and **Informational** (hardening/SBOM):
- **Commit / PR**: Secret scan (`gitleaks`), SAST (`semgrep`), CI lint (`zizmor`).
- **Dependency / Container Build**: SCA (`osv-scanner`/`trivy`), SBOM (`syft`), container lint (`dockle`).
- **IaC / Pre-Deploy**: Policy/IaC scan (`checkov`/`trivy config`/`conftest`) + manual prod approval gate.

## 9. DevOps Mentorship

Explain infrastructure findings in simple English (and simple Sinhala where useful): (1) what the infra/config does, (2) why it is insecure, (3) how an attacker exploits it, (4) exact fix, (5) how to validate the fix, and (6) the core DevOps security principle.
