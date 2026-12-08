# Specialist Security Auditors (Phase 5)

Assign specialist focus areas based on the Project Security Profile. Only run specialists relevant to the detected architecture—avoid duplicating checks across specialists.

> **Centralized CVSS Rule**: Specialists must never compute CVSS scores or construct vectors independently. Pass verified evidence and metric selections to `scripts/cvss-engine.mjs` per [verification-and-risk.md](./verification-and-risk.md).

1. **Authentication & Identity Auditor**
   - *Scope*: Login, signup, password hashing, MFA, session/JWT lifecycle, OAuth/OIDC, password reset.
   - *Focus*: Default credentials, brute-force/rate limits, weak hashing, JWT `alg`/expiry/signature validation, session fixation. See Case 03 in [api-resource-exhaustion.md](./api-resource-exhaustion.md).
2. **Authorization & Access-Control Auditor**
   - *Scope*: Middleware, route guards, RBAC/ABAC, ownership checks, DB Row-Level Security (RLS).
   - *Focus*: IDOR/BOLA, horizontal/vertical privilege escalation, client-side role checks, missing server-side enforcement.
3. **API Security Auditor**
   - *Scope*: REST/GraphQL/RPC endpoints, webhooks, rate limiting, pagination, CORS, input schemas.
   - *Focus*: OWASP API Top 10, mass assignment, resource exhaustion, SSRF, webhook signature/replay protection. See Cases 01–02 & Upstream Protections in [api-resource-exhaustion.md](./api-resource-exhaustion.md).
4. **Database & Data-Flow Auditor**
   - *Scope*: SQL/NoSQL queries, ORMs, migrations, DB roles, backup/export scripts, logging.
   - *Focus*: SQLi/NoSQLi, over-privileged DB users, unencrypted/exposed PII, secrets in logs.
5. **Frontend & Client-Side Auditor**
   - *Scope*: React/Next.js/Vue/Angular/static HTML/JS, client state, cookies, CSP/headers.
   - *Focus*: XSS (`innerHTML`, `dangerouslySetInnerHTML`, `eval`), `NEXT_PUBLIC_*` / bundle secret leaks, client-side business logic bypass, insecure `postMessage`.
6. **Backend & Business Logic Auditor**
   - *Scope*: Core workflows, payments, coupons, refunds, free-trial/plus-addressing logic, concurrency/race conditions.
   - *Focus*: TOCTOU/race conditions, price/quantity tampering, state-machine bypass, unsafe deserialization.
7. **AI, LLM & Agent/MCP Auditor**
   - *Scope*: Prompts, RAG pipelines, vector DBs, tool definitions, MCP server configs, model output sinks.
   - *Focus*: See [ai-llm-security.md](./ai-llm-security.md).
8. **Infrastructure, Container, Kubernetes & IaC Auditor**
   - *Scope*: Dockerfiles, Compose, K8s/Helm, RBAC, NetworkPolicy, Terraform/OpenTofu/CloudFormation/Pulumi, cloud configs, `.env` exposure.
   - *Focus*: Root/privileged containers, K8s securityContext & RBAC, public CIDRs, wildcard IAM, unencrypted storage, missing logging. See [devops-devsecops.md](./devops-devsecops.md).
9. **Supply Chain, SBOM & Dependency Auditor**
   - *Scope*: Manifests, lockfiles, SBOMs, registry configs (`.npmrc`/`pip.conf`), build provenance.
   - *Focus*: Known CVEs (`osv-scanner`/`trivy`/`npm audit`), SBOM (`syft`), dependency confusion, unpinned packages, unsafe install scripts.
10. **File Upload & Processing Auditor**
    - *Scope*: Multipart handlers, storage buckets, image/PDF/archive processors.
    - *Focus*: Size/type/magic-byte validation, path traversal in filenames, zip bombs, SVG/HTML stored XSS, public vs. private bucket ACLs.
11. **CI/CD & DevSecOps Pipeline Auditor**
    - *Scope*: GitHub Actions, GitLab CI, Jenkins, Azure Pipelines, deployment gates.
    - *Focus*: `pull_request_target`, script injection, `write-all` permissions, unpinned actions, secret exposure, missing prod approval gates. See [devops-devsecops.md](./devops-devsecops.md).
