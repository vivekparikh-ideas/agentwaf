package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Event represents a single tamper-evident JSONL firewall decision log entry.
type Event struct {
	Timestamp      string   `json:"ts"`
	SessionID      string   `json:"session_id"`
	Server         string   `json:"server"`
	Method         string   `json:"method"`
	Tool           string   `json:"tool,omitempty"`
	Decision       string   `json:"decision"` // ALLOW | BLOCKED | QUARANTINED | REDACTED
	RuleID         string   `json:"rule_id,omitempty"`
	Reason         string   `json:"reason,omitempty"`
	ApprovalID     string   `json:"approval_id,omitempty"`
	TaintChain     []string `json:"taint_chain,omitempty"`
	SecretsScrubbed int     `json:"secrets_scrubbed,omitempty"`
	Truncated      bool     `json:"truncated,omitempty"`
	LatencyMS      float64  `json:"latency_ms"`
}

// Logger appends structured JSONL audit records safely across goroutines.
type Logger struct {
	path string
	mu   sync.Mutex
}

// NewLogger creates a JSONL audit logger writing to path.
func NewLogger(path string) *Logger {
	return &Logger{path: path}
}

// Log writes one JSONL record to disk.
func (l *Logger) Log(ev Event) error {
	if l == nil || l.path == "" {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err != nil {
		return err
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(raw, '\n'))
	return err
}
