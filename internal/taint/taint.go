package taint

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"agentwaf/internal/policy"
)

// Provenance records exactly when and which MCP tool introduced a taint label.
type Provenance struct {
	Label     policy.ToolRole `json:"label"`
	Server    string          `json:"server"`
	Tool      string          `json:"tool"`
	Timestamp string          `json:"timestamp"`
}

// PendingApproval stores a quarantined high-risk tool call awaiting human confirmation.
type PendingApproval struct {
	ID         string          `json:"id"`
	SessionID  string          `json:"session_id"`
	Server     string          `json:"server"`
	Tool       string          `json:"tool"`
	ArgsHash   string          `json:"args_hash"`
	ArgsSample string          `json:"args_sample"`
	Approved   bool            `json:"approved"`
	CreatedAt  string          `json:"created_at"`
}

// SessionState holds cross-server taint labels and one-time approval tokens.
type SessionState struct {
	SessionID string                     `json:"session_id"`
	Labels    map[policy.ToolRole]bool   `json:"labels"`
	Chain     []Provenance               `json:"chain"`
	Approvals map[string]PendingApproval `json:"approvals"`
	UpdatedAt string                     `json:"updated_at"`
}

// Decision describes the deterministic Information Flow Control (IFC) outcome.
type Decision struct {
	Allowed    bool
	RuleID     string
	Reason     string
	ApprovalID string
	TaintChain []string
}

// Engine manages persistent cross-server session taint state on local disk.
type Engine struct {
	dir string
	mu  sync.Mutex
}

// NewEngine creates a session taint engine backed by state files in dir.
func NewEngine(dir string) *Engine {
	return &Engine{dir: dir}
}

func (e *Engine) statePath(sessionID string) string {
	return filepath.Join(e.dir, sanitize(sessionID)+".json")
}

func (e *Engine) loadLocked(sessionID string) (*SessionState, error) {
	st := &SessionState{
		SessionID: sessionID,
		Labels:    make(map[policy.ToolRole]bool),
		Chain:     []Provenance{},
		Approvals: make(map[string]PendingApproval),
	}
	raw, err := os.ReadFile(e.statePath(sessionID))
	if err != nil {
		if os.IsNotExist(err) {
			return st, nil
		}
		return nil, fmt.Errorf("read session state: %w", err)
	}
	if err := json.Unmarshal(raw, st); err != nil {
		return nil, fmt.Errorf("parse session state: %w", err)
	}
	if st.Labels == nil {
		st.Labels = make(map[policy.ToolRole]bool)
	}
	if st.Approvals == nil {
		st.Approvals = make(map[string]PendingApproval)
	}
	return st, nil
}

func (e *Engine) saveLocked(st *SessionState) error {
	if err := os.MkdirAll(e.dir, 0o700); err != nil {
		return fmt.Errorf("create session dir: %w", err)
	}
	st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal session state: %w", err)
	}
	path := e.statePath(st.SessionID)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write session tmp: %w", err)
	}
	return os.Rename(tmp, path)
}

// CheckCall evaluates Information Flow Control rules BEFORE executing a tool call.
// Rule IFC-EXFIL-01: If session holds BOTH UNTRUSTED and SENSITIVE labels,
// any SINK tool call is blocked unless it matches a destination-scoped sink allowlist
// or has an explicit one-time human approval.
func (e *Engine) CheckCall(
	pol *policy.Policy,
	sessionID, server, tool string,
	args map[string]any,
	argsHash, argsSample string,
) (Decision, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	st, err := e.loadLocked(sessionID)
	if err != nil {
		return Decision{Allowed: false, RuleID: "IFC-ERR", Reason: err.Error()}, err
	}

	// Rule REQUIRE-APPROVAL-01: Unconditional per-tool human approval gate
	// (enforced even during clean/untainted sessions for production write/exec tools).
	if pol.RequiresApproval(server, tool) {
		for id, ap := range st.Approvals {
			if ap.Approved && ap.Server == server && ap.Tool == tool && ap.ArgsHash == argsHash {
				delete(st.Approvals, id) // consume one-time approval
				_ = e.saveLocked(st)
				return Decision{
					Allowed:    true,
					RuleID:     "APPROVAL-GRANTED",
					Reason:     fmt.Sprintf("Approved via human token %s (require_approval policy)", id),
					TaintChain: formatChain(st.Chain),
				}, nil
			}
		}
		reqID := "req_" + randomHex(4)
		st.Approvals[reqID] = PendingApproval{
			ID:         reqID,
			SessionID:  sessionID,
			Server:     server,
			Tool:       tool,
			ArgsHash:   argsHash,
			ArgsSample: argsSample,
			Approved:   false,
			CreatedAt:  time.Now().UTC().Format(time.RFC3339),
		}
		_ = e.saveLocked(st)
		return Decision{
			Allowed:    false,
			RuleID:     "REQUIRE-APPROVAL-01",
			ApprovalID: reqID,
			TaintChain: formatChain(st.Chain),
			Reason: fmt.Sprintf(
				"Tool %s.%s requires explicit human approval by policy (even on clean sessions); run `agentwaf approve %s` to allow this exact call once",
				server, tool, reqID,
			),
		}, nil
	}

	isSink := pol.HasRole(server, tool, policy.RoleSink)
	if !pol.BlockTaintedSink || !isSink {
		return Decision{Allowed: true, TaintChain: formatChain(st.Chain)}, nil
	}

	hasUntrusted := st.Labels[policy.RoleUntrusted]
	hasSensitive := st.Labels[policy.RoleSensitive]

	if !(hasUntrusted && hasSensitive) {
		return Decision{Allowed: true, TaintChain: formatChain(st.Chain)}, nil
	}

	// Destination-scoped sink allowlist: permits pre-trusted destinations (e.g. a
	// specific repo/branch or internal channel) without clearing session taint.
	if ruleName, ok := pol.MatchScopedSink(server, tool, args); ok {
		return Decision{
			Allowed:    true,
			RuleID:     "IFC-SCOPED-ALLOW",
			Reason:     fmt.Sprintf("Allowed by destination-scoped sink rule %q (session taint retained)", ruleName),
			TaintChain: formatChain(st.Chain),
		}, nil
	}

	// Check if a matching one-time human approval already exists
	for id, ap := range st.Approvals {
		if ap.Approved && ap.Server == server && ap.Tool == tool && ap.ArgsHash == argsHash {
			delete(st.Approvals, id) // consume one-time approval
			_ = e.saveLocked(st)
			return Decision{
				Allowed:    true,
				RuleID:     "IFC-APPROVED",
				Reason:     fmt.Sprintf("Approved via human token %s", id),
				TaintChain: formatChain(st.Chain),
			}, nil
		}
	}

	// Quarantine call and issue approval ID for human escape hatch
	reqID := "req_" + randomHex(4)
	st.Approvals[reqID] = PendingApproval{
		ID:         reqID,
		SessionID:  sessionID,
		Server:     server,
		Tool:       tool,
		ArgsHash:   argsHash,
		ArgsSample: argsSample,
		Approved:   false,
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
	}
	_ = e.saveLocked(st)

	return Decision{
		Allowed:    false,
		RuleID:     "IFC-EXFIL-01",
		ApprovalID: reqID,
		TaintChain: formatChain(st.Chain),
		Reason: fmt.Sprintf(
			"Session '%s' holds both UNTRUSTED external input and SENSITIVE private data; outbound/execution sink %s.%s is blocked to prevent prompt-injected exfiltration",
			sessionID, server, tool,
		),
	}, nil
}

// RecordToolResult updates session taint labels AFTER an allowed tool call completes.
func (e *Engine) RecordToolResult(pol *policy.Policy, sessionID, server, tool string) ([]policy.ToolRole, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	st, err := e.loadLocked(sessionID)
	if err != nil {
		return nil, err
	}

	var added []policy.ToolRole
	now := time.Now().UTC().Format(time.RFC3339)
	for _, role := range pol.RolesForTool(server, tool) {
		if role != policy.RoleUntrusted && role != policy.RoleSensitive {
			continue
		}
		if !st.Labels[role] {
			st.Labels[role] = true
			added = append(added, role)
		}
		st.Chain = append(st.Chain, Provenance{
			Label:     role,
			Server:    server,
			Tool:      tool,
			Timestamp: now,
		})
	}
	if len(st.Chain) > 50 {
		st.Chain = st.Chain[len(st.Chain)-50:]
	}
	if err := e.saveLocked(st); err != nil {
		return added, err
	}
	return added, nil
}

// Approve marks a quarantined request ID as approved across stored sessions.
func (e *Engine) Approve(reqID string) (*PendingApproval, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	entries, err := os.ReadDir(e.dir)
	if err != nil {
		return nil, fmt.Errorf("read sessions dir %s: %w", e.dir, err)
	}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		sessID := entry.Name()[:len(entry.Name())-len(".json")]
		st, err := e.loadLocked(sessID)
		if err != nil {
			continue
		}
		if ap, ok := st.Approvals[reqID]; ok {
			ap.Approved = true
			st.Approvals[reqID] = ap
			if err := e.saveLocked(st); err != nil {
				return nil, err
			}
			return &ap, nil
		}
	}
	return nil, fmt.Errorf("approval request %q not found", reqID)
}

// Reset clears taint labels and provenance for a session.
func (e *Engine) Reset(sessionID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	err := os.Remove(e.statePath(sessionID))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// ListSessions returns all stored session states for operational inspection (`agentwaf status`).
func (e *Engine) ListSessions() ([]*SessionState, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	entries, err := os.ReadDir(e.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []*SessionState
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		sessID := entry.Name()[:len(entry.Name())-len(".json")]
		if st, err := e.loadLocked(sessID); err == nil {
			out = append(out, st)
		}
	}
	return out, nil
}

func formatChain(chain []Provenance) []string {
	out := make([]string, 0, len(chain))
	for _, p := range chain {
		out = append(out, fmt.Sprintf("%s:%s.%s", p.Label, p.Server, p.Tool))
	}
	return out
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func sanitize(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			out = append(out, r)
		} else {
			out = append(out, '_')
		}
	}
	if len(out) == 0 {
		return "default"
	}
	return string(out)
}
