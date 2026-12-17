# AgentWAF Mapping to OWASP Top 10 for Agentic Applications (ASI01 - ASI10)

This reference maps shipped AgentWAF runtime controls (v0.4.1) to the **OWASP Top 10 for Agentic Applications**. Each row notes whether AgentWAF provides **Direct**, **Partial**, or **Complementary (Out of Scope)** coverage so security teams can see exact enforcement boundaries without guesswork.

## Quick Summary Matrix

| OWASP ID | Risk Category | Coverage | Shipped AgentWAF Controls | Rule IDs / Config / CLI |
| :--- | :--- | :--- | :--- | :--- |
| **ASI01** | Agent Goal Hijack | **Direct** | Cross-server & cross-transport Information Flow Control (IFC). Tags sessions `UNTRUSTED` on external reads (GitHub issues, web pages, emails) and `SENSITIVE` on private reads, then blocks exfiltration sinks (`slack`, `email`, `http`, `git push`) unless explicitly allowed by destination scope or one-time approval. | `IFC-EXFIL-01`, `IFC-SCOPED-ALLOW`, `scoped_sinks`, `agentwaf approve` |
| **ASI02** | Tool Misuse and Exploitation | **Direct** | Deterministic pre-execution argument filters (blocks `.env`, `~/.ssh`, `~/.aws`, URL-encoded traversal, null bytes, shell pipes, `DROP TABLE`, `rm -rf`), clean-session production approval gates, and response output byte caps. | `ARG-DENY-PATH`, `ARG-DENY-PATTERN`, `REQUIRE-APPROVAL-01`, `require_approval`, `max_output_bytes` |
| **ASI03** | Identity and Privilege Abuse | **Direct** | Ambient credential stripping before spawning `stdio` child processes (removes `SSH_AUTH_SOCK`, `AWS_*`, `GITHUB_TOKEN`, `NPM_TOKEN`, etc. unless explicitly allowlisted), Layer 2 OS sandbox denials for credential directories, and inline secret redaction on tool responses. | `--scrub-env`, `--allow-env`, `scrub_env`, `env_allowlist`, `--sandbox=auto`, `[REDACTED:*]` |
| **ASI04** | Agentic Supply Chain Vulnerabilities | **Direct** | Cryptographic SHA-256 pinning of every tool name, description, and input schema (`agentwaf.lock`), mid-session quarantine when a server emits `notifications/tools/list_changed`, and local config auditing for unpinned `npx -y` / `uvx` / hardcoded keys. | `RUGPULL-01`, `RUGPULL-NOTIFY`, `RUGPULL-PENDING`, `SCHEMA-PIN-OK`, `agentwaf lock`, `agentwaf audit` |
| **ASI05** | Unexpected Code Execution (RCE) | **Direct** | Blocks shell command chaining and reverse-shell patterns at the MCP protocol layer, and confines local `stdio` servers inside macOS Seatbelt (`sandbox-exec`) or hardened Docker containers (`--cap-drop=ALL`, `--network=none`) so compromised child processes cannot escape or phone home. | `ARG-DENY-PATTERN`, `--sandbox=auto`, `--sandbox=seatbelt`, `--sandbox=docker`, `--no-net` |
| **ASI06** | Memory and Context Poisoning | **Partial** | Sanitizes tool outputs by scrubbing leaked secrets and truncating oversized responses before they enter the model context window. Does not inspect vector databases, RAG pipelines, or persistent LLM memory stores outside MCP tool traffic. | `max_output_bytes`, `[REDACTED:*]` |
| **ASI07** | Insecure Inter-Agent Communication | **Partial** | Shares session taint state across local `stdio` (`agentwaf wrap`) and remote `Streamable HTTP / SSE` (`agentwaf serve`) proxies via `--session` / `X-AgentWAF-Session`. Does not govern non-MCP agent-to-agent (A2A) protocols. | `agentwaf serve`, `--session`, `X-AgentWAF-Session` |
| **ASI08** | Cascading Failures | **Direct** | Stops multi-hop tool chains deterministically at the first egress sink or disallowed argument in under 2 ms, caps oversized tool payloads, and fails closed on schema drift or unverified destination paths without invoking an LLM in the loop. | `IFC-EXFIL-01`, `RUGPULL-PENDING`, `max_output_bytes`, fail-closed canonicalization |
| **ASI09** | Human-Agent Trust Exploitation | **Direct** | Reduces approval fatigue by letting benign local work run silently and allowing narrow pre-trusted destinations (`scoped_sinks`), while binding every human approval (`agentwaf approve <req_id>`) to an exact SHA-256 argument hash for single-use execution. | `scoped_sinks`, `REQUIRE-APPROVAL-01`, `agentwaf approve`, `agentwaf status` |
| **ASI10** | Rogue Agents | **Complementary** | Provides immutable local JSONL audit logs and optional async OpenTelemetry (`OTLP/HTTP`) log export so SIEMs and security teams can query every allowed, redacted, and blocked MCP tool call across sessions. Model-level alignment and long-horizon autonomy governance live outside the proxy layer. | `agentwaf tail`, `~/.agentwaf/audit.jsonl`, `otlp_endpoint`, `otlp_headers` |

## Layer-by-Layer Enforcement Breakdown

1. **Layer 1a (`agentwaf wrap`, local `stdio`) and Layer 1b (`agentwaf serve`, remote HTTP/SSE):**
   - **Pre-call checks (before upstream sees the call):** Schema drift quarantine (`RUGPULL-PENDING`), deterministic sensitive-path and destructive-command filters (`ARG-DENY-PATH`, `ARG-DENY-PATTERN`), clean-session production approval gates (`REQUIRE-APPROVAL-01`), and cross-server taint control (`IFC-EXFIL-01` / `IFC-SCOPED-ALLOW`).
   - **Post-call checks (before the LLM sees the response):** SHA-256 schema verification on `tools/list` (`RUGPULL-01`), server notification monitoring on `notifications/tools/list_changed` (`RUGPULL-NOTIFY`), taint label updates (`UNTRUSTED`, `SENSITIVE`), inline secret scrubbing (`[REDACTED:*]`), and byte truncation (`max_output_bytes`).
2. **Layer 2 (OS Process & Network Containment):**
   - **Credential isolation:** `--scrub-env` strips ambient host secrets and `SSH_AUTH_SOCK` before `exec`, passing only minimal system vars plus explicit `env_allowlist` entries.
   - **Kernel sandbox:** `--sandbox=seatbelt` (macOS) or `--sandbox=docker` (Linux/cross-platform) with `--no-net` confines the child process even if it bypasses MCP JSON-RPC and reads files or opens raw sockets directly.
3. **Pre-Flight Posture & Observability:**
   - **Static config audit:** `agentwaf audit` scans local IDE MCP configs (`Claude Code`, `Claude Desktop`, `Cursor`, `Windsurf`) for unpinned `npx -y` / `uvx`, cleartext secrets, unsandboxed `stdio`, and missing `agentwaf` wrappers.
   - **Audit telemetry:** Every decision writes structured JSONL locally and optionally streams asynchronously to any OpenTelemetry `OTLP/HTTP` collector (`otlp_endpoint`).

## Related Docs

- [7-Point MCP Security Checklist](MCP_SECURITY_CHECKLIST.md)
- [Client-Side `.mcp.json` Security Grader](https://vivekparikh-ideas.github.io/agentwaf/)
- [Empirical Audit of 90 Public MCP Servers (Zenodo DOI)](https://doi.org/10.5281/zenodo.25198682)
