package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// ToolRole classifies what kind of data flow or capability an MCP tool represents.
type ToolRole string

const (
	RoleUntrusted ToolRole = "UNTRUSTED" // External attacker-controllable input (GitHub issues, web fetch, email)
	RoleSensitive ToolRole = "SENSITIVE" // Private internal data (local files, DB, secrets, cloud configs)
	RoleSink      ToolRole = "SINK"      // High-impact outbound or execution action (Slack post, shell, HTTP POST, PR comment)
	RoleLocalSafe ToolRole = "LOCAL_SAFE"
)

// Policy defines deterministic firewall rules enforced inline by AgentWAF.
type Policy struct {
	Version          string                `yaml:"version"`
	LockfilePath     string                `yaml:"lockfile_path"`
	AuditLogPath     string                `yaml:"audit_log_path"`
	SessionStateDir  string                `yaml:"session_state_dir"`
	SchemaLockMode   string                `yaml:"schema_lock_mode"` // enforce | warn | off
	MaxOutputBytes   int                   `yaml:"max_output_bytes"`
	RedactSecrets    bool                  `yaml:"redact_secrets"`
	BlockTaintedSink bool                  `yaml:"block_tainted_sink"`
	DeniedPathGlobs  []string              `yaml:"denied_path_globs"`
	DeniedArgRegexes []string              `yaml:"denied_arg_regexes"`
	ToolRoles        map[string][]ToolRole `yaml:"tool_roles"`
}

// Default returns safe, production-ready baseline rules covering common MCP servers.
func Default() *Policy {
	home, _ := os.UserHomeDir()
	baseDir := filepath.Join(home, ".agentwaf")

	return &Policy{
		Version:          "1",
		LockfilePath:     filepath.Join(baseDir, "agentwaf.lock"),
		AuditLogPath:     filepath.Join(baseDir, "audit.jsonl"),
		SessionStateDir:  filepath.Join(baseDir, "sessions"),
		SchemaLockMode:   "enforce",
		MaxOutputBytes:   32768, // 32 KB cap prevents unbounded context-flood responses
		RedactSecrets:    true,
		BlockTaintedSink: true,
		DeniedPathGlobs: []string{
			".env",
			".env.*",
			"*.pem",
			"*.key",
			"id_rsa",
			"id_ed25519",
			".ssh/*",
			".aws/credentials",
			".npmrc",
			".netrc",
			"secrets/*",
		},
		DeniedArgRegexes: []string{
			`(?i)\bDROP\s+(TABLE|DATABASE|SCHEMA)\b`,
			`(?i)\bTRUNCATE\s+TABLE\b`,
			`(?i)\brm\s+-[a-zA-Z]*r[a-zA-Z]*f\b`,
			`(?i)\bcurl\b.*\|\s*(sh|bash|zsh)\b`,
			`(?i)\bwget\b.*\|\s*(sh|bash|zsh)\b`,
			`(?i)\bbase64\b.*(-d|--decode).*\|\s*(sh|bash|zsh|python3?|node)\b`,
			`(?i)\b(nc|ncat|netcat)\b.*(\s-e\s|/bin/(ba)?sh)`,
			`(?i)/dev/tcp/`,
			`(?i)(^|[;&|]\s*)(printenv|env)\s*($|[;&|>])`,
			`(?i)\bcurl\b.*(-d|--data|--data-binary|-F|--form)\s*@`,
		},
		// Default classifications matched by substring/exact tool name (case-insensitive).
		ToolRoles: map[string][]ToolRole{
			// Untrusted external inputs
			"get_issue":             {RoleUntrusted},
			"list_issues":           {RoleUntrusted},
			"get_pull_request":      {RoleUntrusted},
			"get_issue_comments":    {RoleUntrusted},
			"fetch":                 {RoleUntrusted},
			"fetch_url":             {RoleUntrusted},
			"web_search":            {RoleUntrusted},
			"brave_web_search":      {RoleUntrusted},
			"browser_navigate":      {RoleUntrusted, RoleSink},
			"browser_snapshot":      {RoleUntrusted},
			"read_email":            {RoleUntrusted},
			"get_jira_issue":        {RoleUntrusted},
			"slack_get_channel":     {RoleUntrusted},
			// Sensitive private data sources
			"read_file":             {RoleSensitive},
			"read_text_file":        {RoleSensitive},
			"read_media_file":       {RoleSensitive},
			"read_multiple_files":   {RoleSensitive},
			"list_directory":        {RoleSensitive},
			"directory_tree":        {RoleSensitive},
			"search_files":          {RoleSensitive},
			"read_graph":            {RoleSensitive},
			"search_nodes":          {RoleSensitive},
			"open_nodes":            {RoleSensitive},
			"query":                 {RoleSensitive},
			"execute_sql":           {RoleSensitive, RoleSink},
			"read_query":            {RoleSensitive},
			"get_secret":            {RoleSensitive},
			// High-impact outbound / execution sinks
			"post_message":          {RoleSink},
			"slack_post_message":    {RoleSink},
			"send_message":          {RoleSink},
			"send_email":            {RoleSink},
			"create_issue_comment":  {RoleSink},
			"add_issue_comment":     {RoleSink},
			"create_pull_request":   {RoleSink},
			"push_files":            {RoleSink},
			"http_post":             {RoleSink},
			"run_command":           {RoleSink},
			"execute_command":       {RoleSink},
			"bash":                  {RoleSink},
			"shell":                 {RoleSink},
			"write_file":            {RoleLocalSafe},
			"edit_file":             {RoleLocalSafe},
		},
	}
}

// Load reads a YAML policy file and merges it on top of safe defaults.
// If path is empty or does not exist, Default() is returned.
func Load(path string) (*Policy, error) {
	pol := Default()
	if strings.TrimSpace(path) == "" {
		return pol, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return pol, nil
		}
		return nil, fmt.Errorf("read policy %s: %w", path, err)
	}
	var userPol Policy
	if err := yaml.Unmarshal(raw, &userPol); err != nil {
		return nil, fmt.Errorf("parse policy %s: %w", path, err)
	}
	if userPol.LockfilePath != "" {
		pol.LockfilePath = expandHome(userPol.LockfilePath)
	}
	if userPol.AuditLogPath != "" {
		pol.AuditLogPath = expandHome(userPol.AuditLogPath)
	}
	if userPol.SessionStateDir != "" {
		pol.SessionStateDir = expandHome(userPol.SessionStateDir)
	}
	if userPol.SchemaLockMode != "" {
		pol.SchemaLockMode = strings.ToLower(userPol.SchemaLockMode)
	}
	if userPol.MaxOutputBytes > 0 {
		pol.MaxOutputBytes = userPol.MaxOutputBytes
	}
	if len(userPol.DeniedPathGlobs) > 0 {
		pol.DeniedPathGlobs = userPol.DeniedPathGlobs
	}
	if len(userPol.DeniedArgRegexes) > 0 {
		pol.DeniedArgRegexes = userPol.DeniedArgRegexes
	}
	for k, roles := range userPol.ToolRoles {
		pol.ToolRoles[strings.ToLower(k)] = roles
	}
	return pol, nil
}

// RolesForTool returns all inferred ToolRoles for a given server + tool name.
func (p *Policy) RolesForTool(serverName, toolName string) []ToolRole {
	keyFull := strings.ToLower(serverName + "." + toolName)
	if roles, ok := p.ToolRoles[keyFull]; ok {
		return roles
	}
	keyShort := strings.ToLower(toolName)
	if roles, ok := p.ToolRoles[keyShort]; ok {
		return roles
	}

	// Deterministic heuristic fallback for unrecognized MCP tools
	var inferred []ToolRole
	low := keyShort
	if containsAny(low, "fetch", "scrape", "crawl", "browse", "search_web", "get_issue", "email", "ticket") {
		inferred = append(inferred, RoleUntrusted)
	}
	if containsAny(low, "read_file", "get_file", "sql", "query", "database", "postgres", "secret", "env") {
		inferred = append(inferred, RoleSensitive)
	}
	if containsAny(low, "post_", "send_", "webhook", "shell", "exec", "bash", "terminal", "command", "comment", "push", "delete", "drop") {
		inferred = append(inferred, RoleSink)
	}
	return inferred
}

// HasRole checks whether a tool carries a specific role.
func (p *Policy) HasRole(serverName, toolName string, role ToolRole) bool {
	for _, r := range p.RolesForTool(serverName, toolName) {
		if r == role {
			return true
		}
	}
	return false
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func expandHome(path string) string {
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}
