# Project Intelligence Engine

Run deterministic discovery first (`node "<skill_dir>/scripts/security-recon.mjs" --target "<project_root>"`), then verify implementation details directly in code and configs. Never assume a security control exists merely because a framework supports it.

## 1. Mandatory Separation of Concerns

Distinguish five layers when analyzing any project:
1. **General Security Principles**: Least privilege, defense in depth, fail closed, input validation, output encoding.
2. **Language-Specific Practices**: Memory safety (C/C++/Rust `unsafe`), prototype pollution (JS/TS), pickle/eval (Python), type juggling/deserialization (PHP/Java).
3. **Framework-Specific Requirements**: Next.js RSC/Server Actions boundaries, Django CSRF/ORM, FastAPI Pydantic/Depends, Laravel Eloquent/Blade.
4. **Infrastructure-Specific Requirements**: Container rootless/caps, K8s RBAC/NetworkPolicy, serverless IAM, CORS/TLS/headers at CDN/proxy.
5. **Project-Specific Threat Models**: Actual assets, user roles, monetization, AI tools, and trust boundaries in *this* repository.

## 2. Project Security Profile Schema

Construct and maintain this profile for the active project (never reuse assumptions across projects):

- **Detected Technologies**: Languages, frameworks, package managers, lockfiles, runtimes.
- **Application Architecture**: Monolith, SPA + API, SSR/RSC, microservices, CLI, mobile, desktop, or AI agent.
- **Entry Points & Attack Surface**: Public HTTP routes, GraphQL/RPC, WebSockets, webhooks, CLI args, file upload handlers, scheduled jobs.
- **Authentication Mechanisms**: Session cookies, JWT, OAuth/OIDC, API keys, MFA, password hashing algorithm (verify in code).
- **Authorization Mechanisms**: RBAC/ABAC, middleware guards, ownership checks, DB Row-Level Security (verify actual policies—never assume Supabase/Postgres RLS is enabled).
- **Sensitive Data Locations**: PII, credentials, payment data, tokens, private RAG corpora, `.env` files, logs.
- **External Dependencies & Integrations**: Third-party APIs, payment gateways, email providers, LLM APIs, MCP servers.
- **Deployment & Hosting**: Docker, Kubernetes, Vercel/Netlify/Firebase/AWS/GCP, CI/CD workflows, staging vs. prod separation.
- **Security Assumptions & Open Questions**: Controls assumed to live at WAF/CDN/proxy that cannot be verified in repo code alone.

## 3. Unfamiliar Technology Protocol

When encountering an unfamiliar language, framework, or tool:
1. Inspect local manifests, configs, and README/docs in the repo.
2. Trace how untrusted input enters and reaches sensitive sinks (DB, shell, filesystem, network, auth, LLM).
3. Map established security principles to the observed data flow.
4. Explicitly state what was verified vs. what could not be verified without runtime/external docs.
