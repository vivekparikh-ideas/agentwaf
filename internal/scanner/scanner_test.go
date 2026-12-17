package scanner_test

import (
	"testing"

	"agentwaf/internal/scanner"
)

func TestAuditBytesVulnerableAndHardenedConfigs(t *testing.T) {
	vuln := []byte(`{
	  "mcpServers": {
	    "github": {
	      "command": "npx",
	      "args": ["-y", "@modelcontextprotocol/server-github"],
	      "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_` + `ExampleSyntheticToken123456789" }
	    },
	    "filesystem": {
	      "command": "npx",
	      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/work"]
	    },
	    "slack": {
	      "command": "npx",
	      "args": ["-y", "@modelcontextprotocol/server-slack"],
	      "env": { "SLACK_BOT_TOKEN": "xoxb-` + `1234567890-synthetic-test" }
	    }
	  }
	}`)

	rep, err := scanner.AuditBytes(".mcp.json", vuln)
	if err != nil {
		t.Fatalf("AuditBytes failed: %v", err)
	}
	if rep.Grade != "F" || rep.UnpinnedCount != 3 || rep.PlaintextSecrets != 2 || rep.UnsandboxedStdio != 3 || !rep.HasToxicTrifecta {
		t.Fatalf("unexpected vulnerable audit report: %+v", rep)
	}

	hardened := []byte(`{
	  "servers": {
	    "filesystem": {
	      "command": "agentwaf",
	      "args": ["wrap", "--server", "filesystem", "--sandbox=auto", "--scrub-env", "--no-net", "--", "npx", "@modelcontextprotocol/server-filesystem@2025.3.28", "/work"],
	      "env": { "WORKSPACE_TOKEN": "${WORKSPACE_TOKEN}" }
	    }
	  }
	}`)
	rep2, err := scanner.AuditBytes("vscode.mcp.json", hardened)
	if err != nil {
		t.Fatalf("AuditBytes hardened failed: %v", err)
	}
	if rep2.Grade != "A+" || rep2.Score != 100 || rep2.UnpinnedCount != 0 || rep2.PlaintextSecrets != 0 || rep2.UnsandboxedStdio != 0 || rep2.HasToxicTrifecta {
		t.Fatalf("expected Grade A+ (100) for hardened config, got %+v", rep2)
	}
}
