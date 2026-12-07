# AI, LLM, RAG, and Agent / MCP Security Methodology

Treat AI, LLM, RAG, and agentic components as untrusted-input processors operating across strict trust boundaries.

## 1. Core Principle: Boundary Failure vs. Undesirable Output

Distinguish three distinct events:
1. **Undesirable Model Output**: The model hallucinates, uses a bad tone, or refuses/fails a task without crossing a security boundary. *(Quality/safety issue, not automatically an exploitable vulnerability.)*
2. **Prompt Injection Attempt**: Untrusted text attempts to override instructions. *(Expected threat input; only a vulnerability if the system lacks boundary enforcement.)*
3. **Confirmed Security Boundary Failure**: Untrusted input causes unauthorized tool execution, cross-user data leakage, secret exfiltration, privilege escalation, or unvalidated code/SQL execution. *(Confirmed vulnerability.)*

Never treat a system prompt ("Do not reveal secrets" or "Only access user X's data") as a security boundary.

## 2. Attack Surface & Inspection Checklist

### A. System Prompt & Secret Isolation
- Check if secrets, API keys, internal URLs, or PII are injected into system prompts.
- Verify whether system prompt leakage exposes sensitive business logic or credentials.

### B. Direct & Indirect Prompt Injection
- Trace all untrusted inputs entering prompts: user chat, uploaded PDFs/docs, web pages, emails, DB records, tool outputs, GitHub issues.
- Verify if untrusted data is clearly delimited and never concatenated into privileged system/tool-dispatch instructions.

### C. RAG & Retrieval Authorization
- **Cross-User Retrieval Leakage**: Verify vector DB queries filter by authenticated `user_id` / `tenant_id` *before* or *inside* the retrieval query on the server—never rely on LLM filtering or client-supplied tenant IDs.
- **RAG Document Poisoning**: Check who can upload/index documents into shared knowledge bases, and whether ingested content is sanitized/isolated.

### D. Agent Tools & MCP Server Security
- **Tool Permission Analysis**: Inspect MCP server configs and tool definitions for overly broad capabilities (arbitrary shell `exec`, unrestricted filesystem write, unfiltered SQL, SSRF-prone `fetch`).
- **Confirmation Gates**: Verify destructive, financial, or external-communication tools require explicit human confirmation or strict server-side policy checks.
- **Untrusted Tool Responses**: Check if outputs from external APIs, web scrapers, or third-party MCP servers are treated as untrusted data rather than trusted instructions.
- **MCP Secret Handling**: Verify API keys/tokens in MCP configs are not hardcoded in committed files and are scoped to least privilege.

### E. Unsafe Model Output Handling
- **Code/SQL Execution**: Check if LLM output flows into `eval()`, `exec()`, shell commands, raw SQL, or `dangerouslySetInnerHTML` without sandboxing, parameterization, or strict AST/schema validation.
- **File Processing Pipelines**: Check if AI-processed uploads enforce size limits, MIME/magic-byte checks, and isolated parsing.

### F. Token, Cost & Resource Exhaustion
- Check for missing per-user/per-IP rate limits, missing `max_tokens` caps, unbounded agent loops (no max iterations), and unauthenticated LLM endpoints.
- Verify conversation/memory isolation between sessions and users.
