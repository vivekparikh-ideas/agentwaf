# AgentWAF

**Inline Runtime Firewall for Model Context Protocol (MCP) AI Agents.**

AgentWAF sits transparently between AI coding agents (Claude Code, Cursor, Codex, Windsurf) and both local (`stdio`) and remote (`Streamable HTTP / SSE`) MCP servers, enforcing deterministic runtime protections in milliseconds with zero LLM overhead:

- **Anti Tool Rug-Pull (`agentwaf.lock`):** Computes canonical SHA-256 fingerprints over every MCP server's `tools/list` names, descriptions, and JSON schemas on first run and blocks silent upstream mutations.
- **Cross-Server & Cross-Transport Taint Tracking (Information Flow Control):** Tracks `UNTRUSTED` external input and `SENSITIVE` private data labels across connected `stdio` and HTTP/SSE MCP servers; blocks outbound sinks (`slack.post_message`, shell execution, external posts) when a session carries both labels unless explicitly approved by a human (`agentwaf approve <req_id>`).
- **OS-Level Process Sandboxing (`--sandbox`):** Isolates wrapped `stdio` MCP subprocesses via macOS Seatbelt (`sandbox-exec`) or locked-down Docker containers (`--cap-drop=ALL`, `--no-net`) so compromised packages cannot read `~/.ssh` or `~/.aws` outside MCP JSON-RPC.
- **Deterministic Argument & Output Filtering:** Canonicalizes paths, resolves symlinks, blocks sensitive files (`.env`, `~/.ssh`, `.aws/credentials`) and obfuscated shell/SQL patterns, scrubs accidentally leaked API keys/tokens from tool outputs, and truncates oversized responses.
- **Structured JSONL Audit Log & Status View:** Records every allow, block, and redaction decision locally to `~/.agentwaf/audit.jsonl`.

---

## Quickstart

### Build from Source (Go 1.23+)
```bash
make build
```

### Run the Live Security Demo (30 Seconds)
```bash
./bin/agentwaf demo
```

### Wrap Local `stdio` MCP Servers (With Optional OS Sandbox)
Auto-wrap servers in your `.mcp.json` or Cursor/Claude config (saves a `.bak` backup first):
```bash
agentwaf init .mcp.json
```

Or wrap a server manually with OS-level credential-directory sandboxing & network lockout:
```json
{
  "mcpServers": {
    "filesystem": {
      "command": "agentwaf",
      "args": ["wrap", "--server", "filesystem", "--sandbox", "auto", "--no-net", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
```

### Proxy Remote Streamable HTTP / SSE MCP Servers
```bash
agentwaf serve \
  --listen 127.0.0.1:8787 \
  --upstream https://mcp.example.com/mcp \
  --server remote-slack \
  --session default
```
Point your MCP client at `http://127.0.0.1:8787` (health probe available at `/healthz`). Sessions sharing the same `--session` ID automatically share taint state across both local `stdio` and remote HTTP/SSE MCP servers.

### Everyday Commands
```bash
agentwaf status               # Show active sessions, taint labels, pending approvals & audit counts
agentwaf approve <req_id>     # One-time approval for a quarantined sink call
agentwaf reset                # Clear taint labels for the default session
agentwaf lock list            # Inspect pinned SHA-256 tool schema hashes
agentwaf lock reset <server>  # Re-pin after an intentional server upgrade
agentwaf tail -n 20           # View recent JSONL firewall audit events
```

---

## License
Apache-2.0
