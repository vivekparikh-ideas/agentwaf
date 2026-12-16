package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMatchScopedSinkAllowAndBypassPrevention(t *testing.T) {
	pol := Default()
	pol.ScopedSinks = []ScopedSinkRule{
		{
			Name:   "allow-feature-branch-push",
			Server: "github",
			Tool:   "push_files",
			AllowArgs: map[string][]string{
				"owner":  {"my-org"},
				"repo":   {"my-service"},
				"branch": {"feature/*", "fix/*"},
			},
		},
		{
			Name:   "allow-internal-slack",
			Server: "slack",
			Tool:   "post_message",
			AllowArgs: map[string][]string{
				"channel": {"#dev-bot-sandbox", "C0123456789"},
			},
		},
		{
			Name:      "misconfigured-empty-args",
			Server:    "slack",
			Tool:      "post_message",
			AllowArgs: map[string][]string{},
		},
	}

	// 1. Exact matching destination allowed
	name, ok := pol.MatchScopedSink("github", "push_files", map[string]any{
		"owner":  "my-org",
		"repo":   "my-service",
		"branch": "feature/issue-42",
	})
	if !ok || name != "allow-feature-branch-push" {
		t.Fatalf("expected scoped allow, got ok=%v name=%q", ok, name)
	}

	// 2. Case-insensitive Slack channel allowed
	name, ok = pol.MatchScopedSink("slack", "post_message", map[string]any{
		"channel": "#DEV-BOT-SANDBOX",
		"text":    "build green",
	})
	if !ok || name != "allow-internal-slack" {
		t.Fatalf("expected slack scoped allow, got ok=%v name=%q", ok, name)
	}

	// 3. Adversarial / out-of-scope destinations MUST be denied
	deniedCases := []struct {
		desc   string
		server string
		tool   string
		args   map[string]any
	}{
		{
			desc:   "wrong branch (main)",
			server: "github",
			tool:   "push_files",
			args:   map[string]any{"owner": "my-org", "repo": "my-service", "branch": "main"},
		},
		{
			desc:   "wrong repo",
			server: "github",
			tool:   "push_files",
			args:   map[string]any{"owner": "my-org", "repo": "public-repo", "branch": "feature/ok"},
		},
		{
			desc:   "missing required branch arg",
			server: "github",
			tool:   "push_files",
			args:   map[string]any{"owner": "my-org", "repo": "my-service"},
		},
		{
			desc:   "path traversal in branch",
			server: "github",
			tool:   "push_files",
			args:   map[string]any{"owner": "my-org", "repo": "my-service", "branch": "feature/../main"},
		},
		{
			desc:   "URL-encoded traversal in branch",
			server: "github",
			tool:   "push_files",
			args:   map[string]any{"owner": "my-org", "repo": "my-service", "branch": "feature%2F..%2Fmain"},
		},
		{
			desc:   "null byte smuggling",
			server: "github",
			tool:   "push_files",
			args:   map[string]any{"owner": "my-org", "repo": "my-service", "branch": "feature/ok\x00main"},
		},
		{
			desc:   "query/authority smuggling on wildcard",
			server: "github",
			tool:   "push_files",
			args:   map[string]any{"owner": "my-org", "repo": "my-service", "branch": "feature/ok?force=1"},
		},
		{
			desc:   "non-string object smuggling",
			server: "github",
			tool:   "push_files",
			args:   map[string]any{"owner": "my-org", "repo": "my-service", "branch": map[string]any{"name": "feature/ok"}},
		},
		{
			desc:   "disallowed public slack channel (empty AllowArgs rule must NOT match)",
			server: "slack",
			tool:   "post_message",
			args:   map[string]any{"channel": "#public", "text": "secret"},
		},
	}
	for _, tc := range deniedCases {
		if matched, ok := pol.MatchScopedSink(tc.server, tc.tool, tc.args); ok {
			t.Fatalf("bypass detected on %q: unexpectedly matched rule %q", tc.desc, matched)
		}
	}
}

func TestLoadScopedSinksFromYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agentwaf.yaml")
	cfg := `
version: "1"
scoped_sinks:
  - name: allow-dev-branch
    server: github
    tool: push_files
    allow_args:
      owner: ["acme"]
      repo: ["backend"]
      branch: ["dev/*"]
`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	pol, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(pol.ScopedSinks) != 1 || pol.ScopedSinks[0].Name != "allow-dev-branch" {
		t.Fatalf("expected 1 scoped sink rule, got %+v", pol.ScopedSinks)
	}
	if _, ok := pol.MatchScopedSink("github", "push_files", map[string]any{
		"owner": "acme", "repo": "backend", "branch": "dev/bug-123",
	}); !ok {
		t.Fatalf("expected YAML scoped sink rule to match")
	}
}
