# MCP Runtime Security Checklist (90-Server Empirical Benchmark)

A practical, developer-first hardening checklist for connecting AI coding agents (Claude Code, Cursor, Codex, Windsurf, Claude Desktop) to Model Context Protocol (MCP) servers.

---

## Empirical Baseline: Top 90 Public MCP Servers (773,476 Stars)

Precision-checked static audit of the top 90 dedicated public MCP server repositories on GitHub (manual false-positive review dropped 6 prose `npx`/`uvx` matches and 7 non-secret env vars such as `PATH` and `TOKENIZER`; full methodology in [Zenodo DOI 10.5281/zenodo.25198682](https://doi.org/10.5281/zenodo.25198682)):

| Exposure Pattern | Unweighted (`N=90`) | Star-Weighted (`773,476` stars) | Why It Matters |
| :--- | ---: | ---: | :--- |
| **No Output Size Cap** | **83.3%** | — | Single tool response can flood LLM context, spike token bills, and bury prompt injections. |
| **Unsandboxed Local `stdio`** | **74.4%** | **77.4%** | Child process inherits user disk access (`~/.ssh`, `~/.aws`) and ambient shell env vars. |
| **Composite Risk (`>= 3` exposures)** | **58.9%** | — | Majority of servers stack multiple independent attack paths at once. |
| **Unpinned `npx` / `uvx` Execution** | **53.3%** | **52.6%** | Silent overnight package hijacks or Day-14 tool description rug-pulls. |
| **Self-Contained Toxic Trifecta** | **46.7%** | **57.0%** | Single server bundles untrusted input + private data + outbound/exec action sink. |
| **Plaintext Static Credentials** | **30.0%** | **23.1%** | Long-lived admin tokens pasted directly into local JSON configs. |
| **OAuth 2.1 Documented** | **15.6%** | **11.1%** | Scoped, short-lived delegation remains rare among the most popular servers. |
| **Documented `--read-only` Flag** | **14.4%** | — | Most servers default to full write/exec powers (and flags are self-reported). |

---

## The 7-Point MCP Hardening Checklist

### 1. Audit Your Existing Configs First (5 Seconds)
Run the local CLI scanner (zero uploads) or the browser-local grader (`CSP: connect-src 'none'`):
```bash
brew install vivekparikh-ideas/tap/agentwaf
agentwaf audit
```
Or paste your `.mcp.json` locally in your browser: https://vivekparikh-ideas.github.io/agentwaf/

### 2. Pin Package Versions AND Lock Tool Schemas (Stop Rug-Pulls)
- Replace bare `npx -y @org/mcp-server` with an explicit version pin (`@org/mcp-server@1.2.3`).
- Wrap servers with `agentwaf` so canonical SHA-256 hashes of every tool's `(name, description, inputSchema)` are pinned in `agentwaf.lock` (`RUGPULL-01` blocks silent Day-14 description mutations until an owner reviews and runs `agentwaf lock reset <server>`).

### 3. Strip Ambient Shell Credentials Before Spawning Local `stdio` Servers
Spawning a child process inherits your shell's `SSH_AUTH_SOCK`, `AWS_*`, `GITHUB_TOKEN`, and `NPM_TOKEN` before the first JSON-RPC frame is evaluated.
- Use `--scrub-env --allow-env MY_SPECIFIC_TOKEN` (or `scrub_env: true` in `agentwaf.yaml`) to strip inherited shell secrets and `SSH_AUTH_SOCK`.

### 4. Confine Local MCP Servers at the OS Kernel
- Add `--sandbox=auto` (macOS Seatbelt or hardened Docker `--cap-drop=ALL --security-opt=no-new-privileges`) to deny OS-level reads of `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`, `~/.netrc`, and `~/.npmrc`.
- Add `--no-net` for local-only servers (`filesystem`, `sqlite`, `memory`) so compromised packages cannot open raw outbound sockets.

### 5. Enforce Cross-Server & Cross-Transport Taint (Stop the Lethal Trifecta)
- Wrap local `stdio` servers (`agentwaf init .mcp.json`) and proxy remote HTTP/SSE endpoints (`agentwaf serve`) under a shared `--session` ID.
- Normal local coding stays silent; tainted outbound sinks (`UNTRUSTED + SENSITIVE -> SINK`) block automatically in under 1 ms (`IFC-EXFIL-01`).
- Use `scoped_sinks` in `agentwaf.yaml` to allow narrow safe targets (e.g., `my-org/my-service` on `feature/*`) without clearing session taint.

### 6. Gate High-Stakes Production Tools Even on Clean Sessions
- Use capability-scoped backend credentials (for example, a read-only Postgres role) wherever possible.
- Add production write/exec tools (`postgres.execute_sql`, `ssh.run_command`) to `require_approval` in `agentwaf.yaml` so every invocation requires a single-use `agentwaf approve req_xxxx` bound to the exact `(server, tool, argsHash)` even on clean sessions.

### 7. Make Every Decision Queryable (JSONL + OpenTelemetry OTLP)
- Inspect local decisions with `agentwaf tail -n 20` (`~/.agentwaf/audit.jsonl`).
- For team visibility, set `otlp_endpoint` in `agentwaf.yaml` to stream structured OTLP/HTTP JSON logs asynchronously into Parseable, Grafana Loki, Datadog, or your SIEM with zero inline latency impact.
