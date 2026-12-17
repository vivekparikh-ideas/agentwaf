package scanner

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// ServerFinding summarizes deterministic security findings for one MCP server entry.
type ServerFinding struct {
	Name   string   `json:"name"`
	Badges []string `json:"badges"`
	Issues []string `json:"issues"`
}

// ConfigReport holds the security score and breakdown for one MCP JSON config file.
type ConfigReport struct {
	Path             string          `json:"path"`
	Score            int             `json:"score"`
	Grade            string          `json:"grade"`
	TotalServers     int             `json:"total_servers"`
	UnpinnedCount    int             `json:"unpinned_count"`
	PlaintextSecrets int             `json:"plaintext_secrets"`
	UnsandboxedStdio int             `json:"unsandboxed_stdio"`
	HasToxicTrifecta bool            `json:"has_toxic_trifecta"`
	UntrustedServers []string        `json:"untrusted_servers,omitempty"`
	SensitiveServers []string        `json:"sensitive_servers,omitempty"`
	SinkServers      []string        `json:"sink_servers,omitempty"`
	Servers          []ServerFinding `json:"servers"`
}

var (
	untrustedRE = regexp.MustCompile(`(?i)\b(github|gitlab|fetch|web|browser|puppeteer|playwright|firecrawl|brave|search|tavily|exa|gmail|email|mail|jira|zendesk|linear|reddit|twitter|slack|discord|notion|confluence|rss|crawl)\b`)
	sensitiveRE = regexp.MustCompile(`(?i)\b(filesystem|files|fs|postgres|postgresql|mysql|sqlite|mongo|redis|sql|db|database|memory|aws|gcp|azure|cloud|k8s|kubernetes|sentry|stripe|github|drive|notion|vault|secret|env)\b`)
	sinkRE      = regexp.MustCompile(`(?i)\b(slack|discord|email|gmail|mail|smtp|shell|bash|terminal|exec|cmd|command|desktop-commander|github|gitlab|jira|linear|webhook|http|fetch|post|browser|puppeteer|playwright|filesystem|ssh|n8n)\b`)

	secretKeyRE    = regexp.MustCompile(`(?i)(TOKEN|SECRET|API_KEY|APIKEY|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY|AUTH|CREDENTIAL|COOKIE)`)
	nonSecretKeyRE = regexp.MustCompile(`(?i)^(PATH|TOKENIZER|MAX_TOKENS|TOKEN_LIMIT|AUTH_MODE|PUBLIC_KEY|LOG_LEVEL|NODE_ENV|PORT|HOST)$`)
	secretValRE    = regexp.MustCompile(`(?i)(sk_live_|sk_test_|ghp_|github_pat_|AKIA[0-9A-Z]{16}|xox[baprs]-|AIza[0-9A-Za-z_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.|postgresql://[^:]+:[^@]+@|mysql://[^:]+:[^@]+@|Bearer\s+[A-Za-z0-9._-]{12,})`)
	envRefRE       = regexp.MustCompile(`(?i)^(\$\{[A-Za-z0-9_]+\}|\$[A-Za-z0-9_]+|op://|<[A-Z0-9_]+>|YOUR_[A-Z0-9_]+)$`)
	semverPinRE    = regexp.MustCompile(`(@|==)[0-9]+(\.[0-9]+)*`)
)

// DiscoverDefaultConfigs returns existing local MCP config files across common IDE/agent locations.
func DiscoverDefaultConfigs() []string {
	home, _ := os.UserHomeDir()
	candidates := []string{
		".mcp.json",
		filepath.Join(".cursor", "mcp.json"),
	}
	if home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".cursor", "mcp.json"),
			filepath.Join(home, ".claude.json"),
			filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"),
		)
		if runtime.GOOS == "darwin" {
			candidates = append(candidates, filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"))
		} else {
			candidates = append(candidates, filepath.Join(home, ".config", "Claude", "claude_desktop_config.json"))
		}
	}

	seen := make(map[string]bool)
	var found []string
	for _, p := range candidates {
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = p
		}
		if seen[abs] {
			continue
		}
		if info, err := os.Stat(abs); err == nil && !info.IsDir() {
			seen[abs] = true
			found = append(found, p)
		}
	}
	return found
}

// AuditFile reads and audits a single MCP JSON configuration file.
func AuditFile(path string) (*ConfigReport, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return AuditBytes(path, raw)
}

// AuditBytes audits raw MCP JSON bytes (supports mcpServers and servers schemas).
func AuditBytes(path string, raw []byte) (*ConfigReport, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse JSON in %s: %w", path, err)
	}

	var rawServers map[string]any
	if m, ok := doc["mcpServers"].(map[string]any); ok {
		rawServers = m
	} else if m, ok := doc["servers"].(map[string]any); ok {
		rawServers = m
	} else {
		return nil, fmt.Errorf("%s does not contain a top-level \"mcpServers\" or \"servers\" object", path)
	}

	names := make([]string, 0, len(rawServers))
	for k := range rawServers {
		names = append(names, k)
	}
	sort.Strings(names)

	rep := &ConfigReport{
		Path:         path,
		Score:        100,
		TotalServers: len(names),
	}

	for _, name := range names {
		srv, ok := rawServers[name].(map[string]any)
		if !ok {
			continue
		}
		finding := ServerFinding{Name: name}
		cmd, _ := srv["command"].(string)
		cmd = strings.TrimSpace(cmd)
		baseCmd := strings.ToLower(filepath.Base(cmd))
		args := toStringSlice(srv["args"])
		urlVal := firstString(srv, "url", "serverUrl")
		blob := strings.Join([]string{name, cmd, strings.Join(args, " "), urlVal}, " ")

		isAgentWAF := baseCmd == "agentwaf"
		isContainer := baseCmd == "docker" || baseCmd == "podman" || baseCmd == "sandbox-exec"
		hasSandbox := isAgentWAF && hasFlagPrefix(args, "--sandbox") && !hasExact(args, "--sandbox=off")
		hasScrubEnv := isAgentWAF && hasExact(args, "--scrub-env")

		// 1. Supply-chain runner check (npx/uvx/bunx/pnpx)
		if runner, pkg, pinned, ok := detectRunner(cmd, args); ok && !pinned {
			rep.UnpinnedCount++
			rep.Score -= 14
			finding.Badges = append(finding.Badges, "UNPINNED-"+strings.ToUpper(runner))
			finding.Issues = append(finding.Issues, fmt.Sprintf("Unpinned %s package (%s): vulnerable to silent overnight tool rug-pulls", runner, pkg))
		}

		// 2. Plaintext credential check (never echoes raw secret values)
		secHits := detectPlaintextSecrets(srv)
		if len(secHits) > 0 {
			rep.PlaintextSecrets += len(secHits)
			pen := len(secHits) * 12
			if pen > 20 {
				pen = 20
			}
			rep.Score -= pen
			finding.Badges = append(finding.Badges, fmt.Sprintf("%d-PLAINTEXT-SECRET", len(secHits)))
			finding.Issues = append(finding.Issues, secHits...)
		}

		// 3. Transport & sandbox check
		if cmd != "" {
			if !isAgentWAF && !isContainer {
				rep.UnsandboxedStdio++
				rep.Score -= 10
				finding.Badges = append(finding.Badges, "UNSANDBOXED-STDIO")
				finding.Issues = append(finding.Issues, "Runs unsandboxed over host stdio with access to ~/.ssh, ~/.aws, and shell env vars")
			} else if isAgentWAF {
				lbl := "AGENTWAF-WRAPPED"
				if hasSandbox && hasScrubEnv {
					lbl = "AGENTWAF+SANDBOX+SCRUB-ENV"
				} else if hasSandbox {
					lbl = "AGENTWAF+SANDBOX"
				}
				finding.Badges = append(finding.Badges, lbl)
			} else {
				finding.Badges = append(finding.Badges, "CONTAINERIZED")
			}
		} else if urlVal != "" {
			lowURL := strings.ToLower(urlVal)
			isLocal := strings.HasPrefix(lowURL, "http://localhost") || strings.HasPrefix(lowURL, "http://127.0.0.1")
			if strings.HasPrefix(lowURL, "http://") && !isLocal {
				rep.Score -= 14
				finding.Badges = append(finding.Badges, "INSECURE-HTTP")
				finding.Issues = append(finding.Issues, "Remote MCP endpoint uses plaintext http:// instead of HTTPS")
			} else if !isLocal {
				rep.Score -= 6
				finding.Badges = append(finding.Badges, "UNPROXIED-REMOTE")
				finding.Issues = append(finding.Issues, "Direct remote HTTP/SSE MCP bypasses shared local taint tracking (proxy via agentwaf serve)")
			} else {
				finding.Badges = append(finding.Badges, "LOCAL-PROXY")
			}
		}

		// 4. Role classification for cross-server toxic trifecta
		if !isAgentWAF {
			if untrustedRE.MatchString(blob) {
				rep.UntrustedServers = append(rep.UntrustedServers, name)
			}
			if sensitiveRE.MatchString(blob) {
				rep.SensitiveServers = append(rep.SensitiveServers, name)
			}
			if sinkRE.MatchString(blob) {
				rep.SinkServers = append(rep.SinkServers, name)
			}
		}

		if len(finding.Issues) == 0 {
			finding.Issues = append(finding.Issues, "No high-risk configuration exposures detected")
		}
		rep.Servers = append(rep.Servers, finding)
	}

	if len(rep.UntrustedServers) > 0 && len(rep.SensitiveServers) > 0 && len(rep.SinkServers) > 0 {
		rep.HasToxicTrifecta = true
		rep.Score -= 22
	}
	if rep.Score < 0 {
		rep.Score = 0
	}
	rep.Grade = scoreToGrade(rep.Score)
	return rep, nil
}

func scoreToGrade(score int) string {
	switch {
	case score >= 98:
		return "A+"
	case score >= 92:
		return "A"
	case score >= 80:
		return "B"
	case score >= 65:
		return "C"
	case score >= 45:
		return "D"
	default:
		return "F"
	}
}

func detectRunner(cmd string, args []string) (runner, pkg string, pinned, ok bool) {
	base := strings.ToLower(filepath.Base(cmd))
	if base == "agentwaf" {
		for i, a := range args {
			if a == "--" && i+1 < len(args) {
				return detectRunner(args[i+1], args[i+2:])
			}
		}
		return "", "", false, false
	}
	switch base {
	case "npx", "uvx", "bunx", "pnpx":
		for _, a := range args {
			if !strings.HasPrefix(a, "-") {
				pkg = a
				break
			}
		}
		return base, pkg, isPinnedPackage(pkg), true
	default:
		return "", "", false, false
	}
}

func isPinnedPackage(pkg string) bool {
	if pkg == "" || strings.HasPrefix(pkg, "-") {
		return false
	}
	if strings.HasSuffix(strings.ToLower(pkg), "@latest") {
		return false
	}
	if strings.HasPrefix(pkg, "@") {
		slash := strings.IndexByte(pkg, '/')
		if slash == -1 {
			return false
		}
		return semverPinRE.MatchString(pkg[slash+1:])
	}
	return semverPinRE.MatchString(pkg)
}

func detectPlaintextSecrets(srv map[string]any) []string {
	var hits []string
	if env, ok := srv["env"].(map[string]any); ok {
		keys := sortedKeys(env)
		for _, k := range keys {
			v := strings.TrimSpace(fmt.Sprintf("%v", env[k]))
			if v == "" || envRefRE.MatchString(v) {
				continue
			}
			if secretValRE.MatchString(v) {
				hits = append(hits, fmt.Sprintf("Hardcoded credential pattern in env.%s (replace with ${%s})", k, k))
			} else if secretKeyRE.MatchString(k) && !nonSecretKeyRE.MatchString(k) && len(v) >= 8 {
				hits = append(hits, fmt.Sprintf("Plaintext static credential in env.%s (replace with ${%s})", k, k))
			}
		}
	}
	if hdrs, ok := srv["headers"].(map[string]any); ok {
		keys := sortedKeys(hdrs)
		for _, k := range keys {
			v := strings.TrimSpace(fmt.Sprintf("%v", hdrs[k]))
			if v == "" || envRefRE.MatchString(v) {
				continue
			}
			if secretValRE.MatchString(v) || (secretKeyRE.MatchString(k) && len(v) >= 8) {
				hits = append(hits, fmt.Sprintf("Plaintext secret in HTTP header %s", k))
			}
		}
	}
	for _, a := range toStringSlice(srv["args"]) {
		if secretValRE.MatchString(a) {
			hits = append(hits, "Inline credential or DB password embedded directly in CLI args")
			break
		}
	}
	return hits
}

func toStringSlice(v any) []string {
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, elem := range raw {
		out = append(out, fmt.Sprintf("%v", elem))
	}
	return out
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func hasFlagPrefix(args []string, prefix string) bool {
	for _, a := range args {
		if a == prefix || strings.HasPrefix(a, prefix+"=") {
			return true
		}
	}
	return false
}

func hasExact(args []string, target string) bool {
	for _, a := range args {
		if a == target {
			return true
		}
	}
	return false
}
