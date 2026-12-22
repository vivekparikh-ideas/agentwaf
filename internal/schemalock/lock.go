package schemalock

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// ViolationKind classifies why a tools/list response failed schema-lock verification.
const (
	ViolationMutated   = "mutated"
	ViolationAdded     = "added"
	ViolationRemoved   = "removed"
	ViolationDuplicate = "duplicate"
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
	mu      sync.RWMutex
	Version string                           `json:"version"`
	Servers map[string]map[string]PinnedTool `json:"servers"`
}

// Violation describes a detected tool rug-pull, unauthorized addition, removal, or duplicate.
type Violation struct {
	Kind               string `json:"kind"`
	Server             string `json:"server"`
	Tool               string `json:"tool"`
	ExpectedSHA256     string `json:"expected_sha256,omitempty"`
	ActualSHA256       string `json:"actual_sha256,omitempty"`
	PreviousDescSample string `json:"previous_desc_sample,omitempty"`
	CurrentDescSample  string `json:"current_desc_sample,omitempty"`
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
	lf.mu.RLock()
	raw, err := json.MarshalIndent(lf, "", "  ")
	lf.mu.RUnlock()
	if err != nil {
		return fmt.Errorf("marshal lockfile: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create lockfile dir: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write lockfile tmp: %w", err)
	}
	return os.Rename(tmp, path)
}

// IsEnrolled reports whether the given server already has an authoritative pinned tool set.
func (lf *Lockfile) IsEnrolled(server string) bool {
	lf.mu.RLock()
	defer lf.mu.RUnlock()
	return len(lf.Servers[server]) > 0
}

// HasTool reports whether toolName exists in the server's pinned tool set.
func (lf *Lockfile) HasTool(server, toolName string) bool {
	lf.mu.RLock()
	defer lf.mu.RUnlock()
	tools := lf.Servers[server]
	if len(tools) == 0 {
		return false
	}
	_, ok := tools[toolName]
	return ok
}

// VerifyOrPin compares incoming tools/list definitions against pinned hashes.
//   - Server-level Trust-On-First-Use (TOFU): only when a server has no pinned tools yet
//     (initial enrollment or right after `agentwaf lock reset <server>`) is the tool set pinned.
//   - Once enrolled, the pinned tool set is authoritative: newly added tools, removed tools,
//     duplicate tool names, and mutated schemas (full 64-char SHA-256 comparison) are all
//     returned as Violations without mutating the lockfile.
func (lf *Lockfile) VerifyOrPin(server string, tools []ToolDef) (violations []Violation, newlyPinned int, err error) {
	lf.mu.Lock()
	defer lf.mu.Unlock()

	if lf.Servers == nil {
		lf.Servers = make(map[string]map[string]PinnedTool)
	}

	// Sort for deterministic evaluation and violation ordering.
	sorted := make([]ToolDef, len(tools))
	copy(sorted, tools)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })

	// Reject duplicate tool names in a single tools/list payload (fail-closed).
	seen := make(map[string]string, len(sorted))
	hashes := make([]string, len(sorted))
	for i, t := range sorted {
		hash, hErr := HashTool(t)
		if hErr != nil {
			return nil, 0, hErr
		}
		hashes[i] = hash
		if prevHash, dup := seen[t.Name]; dup {
			violations = append(violations, Violation{
				Kind:              ViolationDuplicate,
				Server:            server,
				Tool:              t.Name,
				ExpectedSHA256:    prevHash,
				ActualSHA256:      hash,
				CurrentDescSample: preview(t.Description, 140),
			})
		} else {
			seen[t.Name] = hash
		}
	}
	if len(violations) > 0 {
		return violations, 0, nil
	}

	// Server-level TOFU enrollment: only pin when server has no existing enrollment.
	existingSet := lf.Servers[server]
	if len(existingSet) == 0 {
		now := time.Now().UTC().Format(time.RFC3339)
		enrolledSet := make(map[string]PinnedTool, len(sorted))
		for i, t := range sorted {
			enrolledSet[t.Name] = PinnedTool{
				SHA256:      hashes[i],
				Description: preview(t.Description, 140),
				PinnedAt:    now,
			}
		}
		lf.Servers[server] = enrolledSet
		return nil, len(enrolledSet), nil
	}

	// Authoritative verification for already-enrolled server:
	// 1. Flag newly added tools (never auto-pin) and mutated existing tools (full SHA-256 compare).
	for i, t := range sorted {
		hash := hashes[i]
		existing, ok := existingSet[t.Name]
		if !ok {
			violations = append(violations, Violation{
				Kind:              ViolationAdded,
				Server:            server,
				Tool:              t.Name,
				ActualSHA256:      hash,
				CurrentDescSample: preview(t.Description, 140),
			})
			continue
		}
		if existing.SHA256 != hash {
			violations = append(violations, Violation{
				Kind:               ViolationMutated,
				Server:             server,
				Tool:               t.Name,
				ExpectedSHA256:     existing.SHA256,
				ActualSHA256:       hash,
				PreviousDescSample: existing.Description,
				CurrentDescSample:  preview(t.Description, 140),
			})
		}
	}

	// 2. Flag removed tools (deterministic sorted order).
	pinnedNames := make([]string, 0, len(existingSet))
	for name := range existingSet {
		pinnedNames = append(pinnedNames, name)
	}
	sort.Strings(pinnedNames)
	for _, name := range pinnedNames {
		if _, present := seen[name]; !present {
			existing := existingSet[name]
			violations = append(violations, Violation{
				Kind:               ViolationRemoved,
				Server:             server,
				Tool:               name,
				ExpectedSHA256:     existing.SHA256,
				PreviousDescSample: existing.Description,
			})
		}
	}

	return violations, 0, nil
}

// ResetServer clears pinned hashes for one server (used after an intentional upgrade).
func (lf *Lockfile) ResetServer(server string) {
	lf.mu.Lock()
	defer lf.mu.Unlock()
	delete(lf.Servers, server)
}

func preview(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
