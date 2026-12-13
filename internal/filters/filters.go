package filters

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"agentwaf/internal/policy"
)

// ArgBlock describes a deterministic argument-level firewall rejection.
type ArgBlock struct {
	RuleID string
	Reason string
}

type secretPattern struct {
	Name string
	Re   *regexp.Regexp
}

// Built-in deterministic patterns for high-risk credentials accidentally returned by tools.
var secretPatterns = []secretPattern{
	{Name: "AWS_ACCESS_KEY", Re: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{Name: "STRIPE_SECRET_KEY", Re: regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b`)},
	{Name: "GITHUB_TOKEN", Re: regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[0-9a-zA-Z]{20,}\b`)},
	{Name: "GITHUB_FINE_GRAINED_PAT", Re: regexp.MustCompile(`\bgithub_pat_[0-9a-zA-Z_]{22,}\b`)},
	{Name: "OPENAI_API_KEY", Re: regexp.MustCompile(`\bsk-[a-zA-Z0-9_-]{24,}\b`)},
	{Name: "ANTHROPIC_API_KEY", Re: regexp.MustCompile(`\bsk-ant-[a-zA-Z0-9_-]{20,}\b`)},
	{Name: "SLACK_TOKEN", Re: regexp.MustCompile(`\bxox[baprs]-[0-9a-zA-Z-]{10,}\b`)},
	{Name: "PRIVATE_KEY_BLOCK", Re: regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`)},
	{Name: "ENV_SECRET_ASSIGN", Re: regexp.MustCompile(`(?m)^([A-Z0-9_]*(?:SECRET|PASSWORD|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*)\s*=\s*([^\s#]{8,})`)},
}

// InspectArgs recursively checks tool call arguments against denied path globs and dangerous regexes.
func InspectArgs(pol *policy.Policy, args any) *ArgBlock {
	var compiled []*regexp.Regexp
	for _, pat := range pol.DeniedArgRegexes {
		if re, err := regexp.Compile(pat); err == nil {
			compiled = append(compiled, re)
		}
	}

	var stringsToCheck []string
	collectStrings(args, &stringsToCheck)

	for _, val := range stringsToCheck {
		trimmed := strings.TrimSpace(val)
		if trimmed == "" {
			continue
		}

		// 1) Check sensitive path patterns (e.g., .env, ~/.ssh/id_rsa, .aws/credentials)
		if matchedGlob := matchDeniedPath(trimmed, pol.DeniedPathGlobs); matchedGlob != "" {
			return &ArgBlock{
				RuleID: "ARG-DENY-PATH",
				Reason: fmt.Sprintf("Access to sensitive path %q is blocked by policy rule %q", trimmed, matchedGlob),
			}
		}

		// 2) Check dangerous command / SQL patterns
		for _, re := range compiled {
			if re.MatchString(trimmed) {
				return &ArgBlock{
					RuleID: "ARG-DENY-PATTERN",
					Reason: fmt.Sprintf("Argument matched blocked destructive pattern %q", re.String()),
				}
			}
		}
	}
	return nil
}

// SanitizeOutput redacts leaked secrets and truncates oversized payloads.
// Returns (sanitizedValue, redactedCount, wasTruncated).
func SanitizeOutput(pol *policy.Policy, val any) (any, int, bool) {
	redactedCount := 0
	truncated := false
	out := transformValue(val, pol.RedactSecrets, pol.MaxOutputBytes, &redactedCount, &truncated)
	return out, redactedCount, truncated
}

func transformValue(v any, redact bool, maxBytes int, redacted *int, truncated *bool) any {
	switch x := v.(type) {
	case string:
		s := x
		if redact {
			s = redactString(s, redacted)
		}
		if maxBytes > 0 && len(s) > maxBytes {
			*truncated = true
			s = s[:maxBytes] + fmt.Sprintf("\n...[AgentWAF truncated %d excess bytes]", len(x)-maxBytes)
		}
		return s
	case []any:
		res := make([]any, len(x))
		for i, item := range x {
			res[i] = transformValue(item, redact, maxBytes, redacted, truncated)
		}
		return res
	case map[string]any:
		res := make(map[string]any, len(x))
		for k, item := range x {
			res[k] = transformValue(item, redact, maxBytes, redacted, truncated)
		}
		return res
	default:
		return v
	}
}

func redactString(s string, count *int) string {
	out := s
	for _, sp := range secretPatterns {
		if sp.Name == "ENV_SECRET_ASSIGN" {
			out = sp.Re.ReplaceAllStringFunc(out, func(match string) string {
				*count++
				parts := strings.SplitN(match, "=", 2)
				return strings.TrimSpace(parts[0]) + "=[REDACTED_BY_AGENTWAF]"
			})
			continue
		}
		matches := sp.Re.FindAllStringIndex(out, -1)
		if len(matches) > 0 {
			*count += len(matches)
			out = sp.Re.ReplaceAllString(out, fmt.Sprintf("[REDACTED:%s]", sp.Name))
		}
	}
	return out
}

func matchDeniedPath(val string, globs []string) string {
	candidates := expandPathCandidates(val)
	for _, cand := range candidates {
		norm := strings.ToLower(strings.ReplaceAll(cand, "\\", "/"))
		base := filepath.Base(norm)
		for _, g := range globs {
			gNorm := strings.ToLower(strings.ReplaceAll(g, "\\", "/"))
			if ok, _ := filepath.Match(gNorm, base); ok {
				return g
			}
			if ok, _ := filepath.Match(gNorm, norm); ok {
				return g
			}
			cleanGlob := strings.TrimSuffix(gNorm, "/*")
			if strings.HasSuffix(norm, "/"+gNorm) || strings.Contains(norm, "/"+cleanGlob+"/") {
				return g
			}
		}
	}
	return ""
}

var shellTokenSplitter = regexp.MustCompile(`[\s;|&><'"` + "`" + `()=]+`)

// expandPathCandidates normalizes obfuscated paths, resolves symlinks when present,
// and extracts embedded path tokens from shell commands (e.g. `cat /app/.env | base64`).
func expandPathCandidates(raw string) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}

	// Strip null bytes (prevents `.env\x00.txt` truncation bypasses)
	cleanRaw := strings.ReplaceAll(raw, "\x00", "")
	if idx := strings.IndexByte(raw, 0); idx >= 0 {
		add(raw[:idx])
	}

	rawTokens := []string{cleanRaw}
	// Also inspect individual tokens inside compound shell/code strings
	for _, tok := range shellTokenSplitter.Split(cleanRaw, -1) {
		if tok != "" && tok != cleanRaw {
			rawTokens = append(rawTokens, tok)
		}
	}

	home, _ := os.UserHomeDir()
	for _, tok := range rawTokens {
		// Decode URL-encoded obfuscation up to 2 passes (e.g. %2eenv, %252eenv)
		variants := []string{tok}
		cur := tok
		for i := 0; i < 2; i++ {
			if unesc, err := url.PathUnescape(cur); err == nil && unesc != cur {
				variants = append(variants, unesc)
				cur = unesc
			} else {
				break
			}
		}

		for _, v := range variants {
			add(v)
			// Strip leading file:// URI prefix if present
			vNoURI := strings.TrimPrefix(v, "file://")
			// Expand ~/ prefix
			if strings.HasPrefix(vNoURI, "~/") && home != "" {
				vNoURI = filepath.Join(home, vNoURI[2:])
			}
			// Canonicalize `..` and `.` path traversal sequences
			cleaned := filepath.Clean(strings.ReplaceAll(vNoURI, "\\", "/"))
			add(cleaned)

			// Resolve real symlink target on disk if the path exists locally
			if resolved, err := filepath.EvalSymlinks(cleaned); err == nil && resolved != "" {
				add(resolved)
			}
		}
	}
	return out
}

func collectStrings(v any, out *[]string) {
	switch x := v.(type) {
	case string:
		*out = append(*out, x)
	case []any:
		for _, item := range x {
			collectStrings(item, out)
		}
	case map[string]any:
		for _, item := range x {
			collectStrings(item, out)
		}
	}
}
