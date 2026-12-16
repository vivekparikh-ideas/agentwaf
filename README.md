<p align="center">
  <img src="docs/logo.svg" width="88" height="88" alt="AgentWAF Logo" />
</p>

<h1 align="center">AgentWAF</h1>

<p align="center">
  <strong>Sub-millisecond inline runtime firewall and OS sandbox for Model Context Protocol (MCP) AI agents.</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache 2.0" /></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/Go-1.23+-00ADD8.svg" alt="Go 1.23+" /></a>
  <a href="https://doi.org/10.5281/zenodo.25198682"><img src="https://zenodo.org/badge/DOI/10.5281/zenodo.25198682.svg" alt="Zenodo DOI" /></a>
  <a href="https://vivekparikh-ideas.github.io/agentwaf/"><img src="https://img.shields.io/badge/Try-.mcp.json_Security_Grader-22c55e.svg" alt="MCP Config Security Grader" /></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Security-SECURITY.md-green.svg" alt="Security Policy" /></a>
</p>

<p align="center">
  <strong><a href="https://vivekparikh-ideas.github.io/agentwaf/">Grade your .mcp.json in 5 seconds (100% client-side, zero uploads) &rarr;</a></strong>
</p>

AgentWAF is a single-binary Go proxy that sits transparently between AI agents (Claude Code, Cursor, Codex, Windsurf) and both local (`stdio`) and remote (`Streamable HTTP / SSE`) MCP servers. It enforces deterministic runtime security in under 2 ms with zero LLM calls and zero changes to existing clients or MCP servers.

![AgentWAF Without vs. With Prompt-Injection Workflow](docs/workflow.gif)

---

## How It Works (The Office Building Mental Model)

![AgentWAF Two-Layer Architecture](docs/architecture.svg)

Think of your laptop and connected MCP tools as a high-security office building:

- **Your AI Agent = A Brilliant, Gullible Intern.** Fast at reading code and calling tools, but obeys untrusted instructions hidden inside public GitHub issues, web pages, or emails.
- **Layer 1a (`agentwaf wrap`, local `stdio`) = The Front Desk Guard.** Inspects every local JSON-RPC request and response. Blocks `.env`, `~/.ssh`, `~/.aws`, symlinks, URL-encoded path traversal, shell pipes, and destructive SQL/shell commands, pins tool schemas with SHA-256 (`agentwaf.lock`) against overnight rug-pulls, and scrubs leaked API keys from tool outputs.
- **Layer 1b (`agentwaf serve`, remote HTTP/SSE) = The Loading Dock Guard + Conveyor Belt X-Ray.** Proxies remote HTTP endpoints and scans live `text/event-stream` (SSE) frames inline. Shares session taint state with the Front Desk Guard (`~/.agentwaf/sessions/`), like a shared walkie-talkie: taint from a local `stdio` GitHub issue blocks exfiltration over a remote HTTP Slack server.
- **Layer 2 (`--sandbox=auto --no-net`) = A Locked Glass Room + Signal Jammer.** Even if a compromised third-party `npx -y` package ignores MCP JSON-RPC and tries to read `~/.ssh/id_rsa` or open a raw TCP socket directly from Node/Python, macOS Seatbelt (`sandbox-exec`) or hardened Docker (`--cap-drop=ALL`, `--network=none`) blocks it at the OS kernel.

---

## Try the 2-Second Demo (Zero Setup, Zero API Keys)

![AgentWAF Live Terminal Demo](docs/demo.gif)

```bash
make build
./bin/agentwaf demo
```

Sample output from the real firewall engine:

```text
[Scenario A] Cross-Server Prompt-Injection Secret Exfiltration
  Step 1: github.get_issue(#42)        -> ALLOWED (Session tagged: UNTRUSTED)
  Step 2: filesystem.read_file(.env)   -> [AgentWAF BLOCKED · Rule: ARG-DENY-PATH · 0.06ms]
  Step 3: filesystem.read_file(config) -> ALLOWED + SECRET REDACTED (Session tagged: SENSITIVE)
          Sanitized response to LLM:   {"content":"export const stripeKey = '[REDACTED:STRIPE_SECRET_KEY]';"}
  Step 4: slack.post_message(#public)  -> [AgentWAF BLOCKED · Rule: IFC-EXFIL-01 · 0.23ms]
          Taint chain: UNTRUSTED:github.get_issue -> SENSITIVE:filesystem.read_file
          If intentional, run: agentwaf approve req_f7c3c4c9

[Scenario B] Silent Upstream Tool Rug-Pull (Unpinned npx -y)
  Day 1:  tools/list (v1.0.0 clean)    -> PINNED SHA-256 hash to agentwaf.lock
  Day 14: tools/list (v1.0.1 poisoned) -> [AgentWAF BLOCKED · Rule: RUGPULL-01 · 0.01ms]
```

---

## Install

### Option 1: Homebrew (macOS & Linux)
```bash
brew install vivekparikh-ideas/tap/agentwaf
agentwaf demo
```

### Option 2: Pre-Built Binary (GitHub Releases)
Download the latest macOS (`arm64` / `amd64`) or Linux (`amd64` / `arm64`) archive from the **Releases** page, verify against `checksums.txt`, and place `agentwaf` on your `PATH`.

### Option 3: Build from Source (Go 1.23+)
```bash
git clone https://github.com/vivekparikh-ideas/agentwaf.git
cd agentwaf
make build
./bin/agentwaf demo
```

---

## Quickstart

### 1. Auto-Wrap Local `stdio` MCP Servers
Creates a `.bak` backup and wraps every server in your `.mcp.json` (or Cursor / Claude Desktop config) idempotently:
```bash
agentwaf init .mcp.json
```

Or wrap a server explicitly with Layer 2 OS sandboxing and outbound network lockout:
```json
{
  "mcpServers": {
    "filesystem": {
      "command": "agentwaf",
      "args": [
        "wrap",
        "--server", "filesystem",
        "--sandbox", "auto",
        "--no-net",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "."
      ]
    }
  }
}
```

### 2. Proxy Remote Streamable HTTP / SSE MCP Servers
```bash
agentwaf serve \
  --listen 127.0.0.1:8787 \
  --upstream https://mcp.example.com/mcp \
  --server remote-slack \
  --session default
```
Point your MCP client at `http://127.0.0.1:8787` (health probe available at `GET /healthz`). Any `stdio` wrap and `HTTP/SSE` proxy using the same `--session` ID (or `X-AgentWAF-Session` header) share live taint state automatically.

### 3. Everyday Operator Commands
```bash
agentwaf status               # Active sessions, taint chains, pending approvals, sandbox mode & audit totals
agentwaf approve <req_id>     # One-time approval for a quarantined outbound sink call (cannot be replayed)
agentwaf reset                # Clear taint labels for the default session
agentwaf lock list            # Inspect pinned SHA-256 tool schema fingerprints
agentwaf lock reset <server>  # Re-pin after verifying an intentional upstream upgrade
agentwaf tail -n 20           # View recent structured JSONL audit events (~/.agentwaf/audit.jsonl)
```

### 4. Destination-Scoped Sink Allowlists (`agentwaf.yaml`)
Reduce approval friction in long-lived tainted sessions without clearing session taint by allowlisting narrow, pre-trusted destinations (for example, pushing to a specific repo and feature branch while still blocking `main` or arbitrary Slack channels):

```yaml
version: "1"
scoped_sinks:
  - name: allow-dev-branch-push
    server: github
    tool: push_files
    allow_args:
      owner: ["my-org"]
      repo: ["my-service"]
      branch: ["feature/*", "fix/*"]
  - name: allow-internal-sandbox-slack
    server: slack
    tool: post_message
    allow_args:
      channel: ["#dev-bot-sandbox"]
```

Pass `--policy ./agentwaf.yaml` to `agentwaf wrap` or `agentwaf serve`. Rules fail closed (all listed `allow_args` keys must be present, URL-decoded/canonicalized values reject `..` traversal and control characters, Layer 1 path/command deny rules always win, session taint is retained, and every scoped allow is logged to `audit.jsonl` as `IFC-SCOPED-ALLOW`).

---

## Verified Benchmark Summary

Evaluated across 58 automated tests (adversarial red-team cases, unmodified `@modelcontextprotocol/server-filesystem` and `server-memory`, live HTTP/SSE streams, and macOS Seatbelt kernel tests):

| Metric | Measured Result |
| :--- | :--- |
| Adversarial Attacks Blocked | **34 / 34 (100%)** |
| Upstream Server Hits on Blocked Attacks | **0** |
| Benign Developer Workflows (False Positives) | **0% False Positives** |
| Warm Inline Latency (`stdio` median / real npm FS block) | **0.26 ms / 0.18 ms** |
| Live HTTP/SSE Inspection & Cross-Transport IFC Latency | **0.51 - 1.96 ms** |

Run the built-in Go race-checked test suite locally:
```bash
go test -race -v ./...
```

---

## Research Paper

Read the full empirical audit of the top 90 public MCP servers (773,476 combined GitHub stars) and two-layer inline architecture:

- **Preprint (Zenodo DOI):** [AgentWAF: Securing the Model Context Protocol at Runtime - An Empirical Audit of 90 MCP Servers and Two-Layer Inline Enforcement](https://doi.org/10.5281/zenodo.25198682)

---

## Security & Contact

- **Vulnerability Reports:** See [SECURITY.md](SECURITY.md).
- **Questions or Deployment Feedback:** `vivek.parikh@gmail.com`

## License

[Apache-2.0](LICENSE)
