package policy

import (
	"fmt"
	"net/url"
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

// ScopedSinkRule allows a tainted session to invoke a specific SINK tool only when
// every required destination argument matches an explicitly allowlisted value or glob.
// Session taint is retained; any non-matching destination or other sink remains blocked.
type ScopedSinkRule struct {
	Name      string              `yaml:"name"`
	Server    string              `yaml:"server"`     // optional exact server name or "*"
	Tool      string              `yaml:"tool"`       // exact tool name or "*"
	AllowArgs map[string][]string `yaml:"allow_args"` // ALL listed keys must be present and match
}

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
	ScopedSinks      []ScopedSinkRule      `yaml:"scoped_sinks"`
	RequireApproval  []string              `yaml:"require_approval"` // tools requiring 1-time approve even on clean sessions
	ScrubEnv         bool                  `yaml:"scrub_env"`        // strip ambient shell credentials (SSH_AUTH_SOCK, AWS_*, etc.) on stdio spawn
	EnvAllowlist     []string              `yaml:"env_allowlist"`    // explicit env var names/prefixes allowed when scrub_env is enabled
	OTLPEndpoint     string                `yaml:"otlp_endpoint"`    // optional OTLP/HTTP logs endpoint (e.g. http://127.0.0.1:4318/v1/logs)
	OTLPHeaders      map[string]string     `yaml:"otlp_headers"`     // optional headers for OTLP exporter (e.g. Authorization)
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
	if len(userPol.ScopedSinks) > 0 {
		pol.ScopedSinks = userPol.ScopedSinks
	}
	if len(userPol.RequireApproval) > 0 {
		pol.RequireApproval = userPol.RequireApproval
	}
	if userPol.ScrubEnv {
		pol.ScrubEnv = true
	}
	if len(userPol.EnvAllowlist) > 0 {
		pol.EnvAllowlist = userPol.EnvAllowlist
	}
	if strings.TrimSpace(userPol.OTLPEndpoint) != "" {
		pol.OTLPEndpoint = strings.TrimSpace(userPol.OTLPEndpoint)
	}
	if len(userPol.OTLPHeaders) > 0 {
		pol.OTLPHeaders = userPol.OTLPHeaders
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

// RequiresApproval reports whether a specific server/tool requires explicit
// one-time human approval even during a clean (untainted) session.
func (p *Policy) RequiresApproval(serverName, toolName string) bool {
	if len(p.RequireApproval) == 0 {
		return false
	}
	full := strings.ToLower(serverName + "." + toolName)
	short := strings.ToLower(toolName)
	srvWild := strings.ToLower(serverName + ".*")
	for _, raw := range p.RequireApproval {
		entry := strings.ToLower(strings.TrimSpace(raw))
		if entry == "" {
			continue
		}
		if entry == full || entry == short || entry == srvWild || entry == "*" {
			return true
		}
	}
	return false
}

// MatchScopedSink returns (ruleName, true) if a SINK call under taint matches a
// destination-scoped allowlist rule. Rules fail closed: AllowArgs must be non-empty,
// every listed argument key must be present, and every canonicalized value must
// satisfy at least one allowlisted exact value or safe wildcard pattern.
func (p *Policy) MatchScopedSink(serverName, toolName string, args map[string]any) (string, bool) {
	if len(p.ScopedSinks) == 0 || len(args) == 0 {
		return "", false
	}
	for _, rule := range p.ScopedSinks {
		if len(rule.AllowArgs) == 0 {
			continue // fail closed: never allow unscoped wildcard sink bypass
		}
		if rule.Server != "" && rule.Server != "*" && !strings.EqualFold(rule.Server, serverName) {
			continue
		}
		if rule.Tool == "" {
			continue
		}
		if rule.Tool != "*" &&
			!strings.EqualFold(rule.Tool, toolName) &&
			!strings.EqualFold(rule.Tool, serverName+"."+toolName) {
			continue
		}

		allMatched := true
		for key, patterns := range rule.AllowArgs {
			if len(patterns) == 0 {
				allMatched = false
				break
			}
			val, found := lookupArg(args, key)
			if !found || !matchArgValue(val, patterns) {
				allMatched = false
				break
			}
		}
		if allMatched {
			name := strings.TrimSpace(rule.Name)
			if name == "" {
				name = serverName + "." + toolName
			}
			return name, true
		}
	}
	return "", false
}

func lookupArg(args map[string]any, key string) (any, bool) {
	if v, ok := args[key]; ok {
		return v, true
	}
	for k, v := range args {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return nil, false
}

func matchArgValue(val any, patterns []string) bool {
	switch v := val.(type) {
	case string:
		return matchSingleScopedValue(v, patterns)
	case []string:
		if len(v) == 0 {
			return false
		}
		for _, elem := range v {
			if !matchSingleScopedValue(elem, patterns) {
				return false
			}
		}
		return true
	case []any:
		if len(v) == 0 {
			return false
		}
		for _, elem := range v {
			s, ok := elem.(string)
			if !ok || !matchSingleScopedValue(s, patterns) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func canonicalizeScopedValue(raw string) (string, bool) {
	if strings.TrimSpace(raw) == "" {
		return "", false
	}
	// Reject null bytes or ASCII control characters before and after decoding.
	cur := raw
	for i := 0; i < 3; i++ {
		if hasControlChar(cur) {
			return "", false
		}
		decoded, err := url.PathUnescape(cur)
		if err != nil || decoded == cur {
			break
		}
		cur = decoded
	}
	if hasControlChar(cur) {
		return "", false
	}
	cur = strings.TrimSpace(cur)
	if cur == "" {
		return "", false
	}
	// Reject path traversal segments anywhere in destination values.
	if strings.Contains(cur, "..") || strings.Contains(cur, "\\") {
		return "", false
	}
	return cur, true
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func matchSingleScopedValue(raw string, patterns []string) bool {
	cand, ok := canonicalizeScopedValue(raw)
	if !ok {
		return false
	}
	lowCand := strings.ToLower(cand)
	for _, pat := range patterns {
		p := strings.TrimSpace(pat)
		if p == "" {
			continue
		}
		lowPat := strings.ToLower(p)
		if !strings.Contains(lowPat, "*") {
			if lowCand == lowPat {
				return true
			}
			continue
		}
		// Reject delimiter/authority/query smuggling characters on wildcard globs
		// unless explicitly present in the allowlisted pattern itself.
		if strings.ContainsAny(lowCand, " \t?@") && !strings.ContainsAny(lowPat, " \t?@") {
			continue
		}
		if strings.Contains(lowCand, "#") && !strings.Contains(lowPat, "#") {
			continue
		}
		if wildcardMatch(lowPat, lowCand) {
			return true
		}
	}
	return false
}

// wildcardMatch matches '*' against zero or more characters in s.
func wildcardMatch(pattern, s string) bool {
	pIdx, sIdx := 0, 0
	starIdx, matchIdx := -1, 0
	for sIdx < len(s) {
		if pIdx < len(pattern) && pattern[pIdx] == s[sIdx] {
			pIdx++
			sIdx++
		} else if pIdx < len(pattern) && pattern[pIdx] == '*' {
			starIdx = pIdx
			matchIdx = sIdx
			pIdx++
		} else if starIdx != -1 {
			pIdx = starIdx + 1
			matchIdx++
			sIdx = matchIdx
		} else {
			return false
		}
	}
	for pIdx < len(pattern) && pattern[pIdx] == '*' {
		pIdx++
	}
	return pIdx == len(pattern)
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
