package schemalock

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// ToolDef represents the subset of an MCP tools/list item that is hashed and pinned.
type ToolDef struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	InputSchema any    `json:"inputSchema,omitempty"`
}

// PinnedTool stores the expected cryptographic fingerprint for one MCP tool.
type PinnedTool struct {
	SHA256      string `json:"sha256"`
	Description string `json:"description_preview"`
	PinnedAt    string `json:"pinned_at"`
}

// Lockfile holds pinned SHA-256 tool hashes grouped by MCP server name.
type Lockfile struct {
	Version string                           `json:"version"`
	Servers map[string]map[string]PinnedTool `json:"servers"`
}

// Violation describes a detected tool rug-pull or schema mutation.
type Violation struct {
	Server             string `json:"server"`
	Tool               string `json:"tool"`
	ExpectedSHA256     string `json:"expected_sha256"`
	ActualSHA256       string `json:"actual_sha256"`
	PreviousDescSample string `json:"previous_desc_sample"`
	CurrentDescSample  string `json:"current_desc_sample"`
}

// HashTool produces a canonical SHA-256 fingerprint over tool name, description, and schema.
// Go's encoding/json deterministically sorts map keys, making hashing stable across runs.
func HashTool(t ToolDef) (string, error) {
	canonical, err := json.Marshal(t)
	if err != nil {
		return "", fmt.Errorf("marshal tool %s: %w", t.Name, err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// Load reads a lockfile from disk, initializing an empty structure if none exists yet.
func Load(path string) (*Lockfile, error) {
	lf := &Lockfile{
		Version: "1",
		Servers: make(map[string]map[string]PinnedTool),
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return lf, nil
		}
		return nil, fmt.Errorf("read lockfile %s: %w", path, err)
	}
	if err := json.Unmarshal(raw, lf); err != nil {
		return nil, fmt.Errorf("parse lockfile %s: %w", path, err)
	}
	if lf.Servers == nil {
		lf.Servers = make(map[string]map[string]PinnedTool)
	}
	return lf, nil
}

// Save atomically persists the lockfile to disk.
func (lf *Lockfile) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create lockfile dir: %w", err)
	}
	raw, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal lockfile: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write lockfile tmp: %w", err)
	}
	return os.Rename(tmp, path)
}

// VerifyOrPin compares incoming tools/list definitions against pinned hashes.
// - First-seen tools are automatically pinned (Trust-On-First-Use) and saved.
// - Previously pinned tools whose hash changed are returned as rug-pull Violations.
func (lf *Lockfile) VerifyOrPin(server string, tools []ToolDef) (violations []Violation, newlyPinned int, err error) {
	if lf.Servers[server] == nil {
		lf.Servers[server] = make(map[string]PinnedTool)
	}
	now := time.Now().UTC().Format(time.RFC3339)

	// Sort for deterministic output
	sorted := make([]ToolDef, len(tools))
	copy(sorted, tools)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })

	for _, t := range sorted {
		hash, hErr := HashTool(t)
		if hErr != nil {
			return nil, newlyPinned, hErr
		}
		existing, ok := lf.Servers[server][t.Name]
		if !ok {
			lf.Servers[server][t.Name] = PinnedTool{
				SHA256:      hash,
				Description: preview(t.Description, 140),
				PinnedAt:    now,
			}
			newlyPinned++
			continue
		}
		if existing.SHA256 != hash {
			violations = append(violations, Violation{
				Server:             server,
				Tool:               t.Name,
				ExpectedSHA256:     existing.SHA256,
				ActualSHA256:       hash,
				PreviousDescSample: existing.Description,
				CurrentDescSample:  preview(t.Description, 140),
			})
		}
	}
	return violations, newlyPinned, nil
}

// ResetServer clears pinned hashes for one server (used after an intentional upgrade).
func (lf *Lockfile) ResetServer(server string) {
	delete(lf.Servers, server)
}

func preview(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
