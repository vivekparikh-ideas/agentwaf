# AgentWAF

**Inline Runtime Firewall for Model Context Protocol (MCP) AI Agents.**

AgentWAF sits transparently between your AI coding agent (Claude Code, Cursor, Codex, Windsurf) and local MCP servers (`stdio`), enforcing deterministic runtime protections in milliseconds with zero LLM overhead:

- **Anti Tool Rug-Pull (`agentwaf.lock`):** Computes canonical SHA-256 fingerprints over every MCP server's `tools/list` names, descriptions, and schemas on first run and blocks silent upstream mutations.
- **Cross-Server Taint Tracking (Information Flow Control):** Tracks `UNTRUSTED` external input and `SENSITIVE` private data labels across connected MCP servers; blocks outbound sinks (`slack.post_message`, shell execution, external posts) when a session carries both labels unless explicitly approved by a human (`agentwaf approve <req_id>`).
- **Deterministic Argument & Output Filtering:** Blocks access to sensitive paths (`.env`, `~/.ssh`, `.aws/credentials`) and destructive SQL/shell patterns, scrubs accidentally leaked API keys/tokens from tool outputs, and truncates oversized responses.
- **Structured JSONL Audit Log:** Records every allow, block, and redaction decision locally to `~/.agentwaf/audit.jsonl`.

---

## Quickstart

### Build from Source (Go 1.23+)
```bash
go build -o bin/agentwaf ./cmd/agentwaf
```

### Run the Live Security Demo (30 Seconds)
Watch AgentWAF stop both a **cross-server prompt-injection secret exfiltration** and a **silent tool rug-pull** using the live inline firewall engine:
```bash
./bin/agentwaf demo
```

### Wrap Existing MCP Servers Automatically
Automatically wrap servers in your `.mcp.json` or Cursor/Claude config (creates a `.bak` backup first):
```bash
agentwaf init .mcp.json
```

Or wrap a single server manually:
```json
{
  "mcpServers": {
    "github": {
      "command": "agentwaf",
      "args": ["wrap", "--server", "github", "--", "npx", "-y", "@modelcontextprotocol/server-github"]
    }
  }
}
```

### Everyday Commands
```bash
agentwaf approve <req_id>     # One-time approval for a quarantined sink call
agentwaf reset                # Clear taint labels for the default session
agentwaf lock list            # Inspect pinned SHA-256 tool schema hashes
agentwaf lock reset <server>  # Re-pin after an intentional server upgrade
agentwaf tail -n 20           # View recent JSONL firewall audit events
```

---

## License
Apache-2.0
