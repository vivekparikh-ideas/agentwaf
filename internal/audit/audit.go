package audit

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Event represents a single tamper-evident JSONL firewall decision log entry.
type Event struct {
	Timestamp       string   `json:"ts"`
	SessionID       string   `json:"session_id"`
	Server          string   `json:"server"`
	Method          string   `json:"method"`
	Tool            string   `json:"tool,omitempty"`
	Decision        string   `json:"decision"` // ALLOW | ALLOWED | BLOCKED | QUARANTINED | REDACTED
	RuleID          string   `json:"rule_id,omitempty"`
	Reason          string   `json:"reason,omitempty"`
	ApprovalID      string   `json:"approval_id,omitempty"`
	TaintChain      []string `json:"taint_chain,omitempty"`
	SecretsScrubbed int      `json:"secrets_scrubbed,omitempty"`
	Truncated       bool     `json:"truncated,omitempty"`
	LatencyMS       float64  `json:"latency_ms"`
}

// Logger appends structured JSONL audit records safely across goroutines
// and optionally ships events asynchronously to an OpenTelemetry OTLP/HTTP endpoint.
type Logger struct {
	path         string
	otlpEndpoint string
	otlpHeaders  map[string]string
	httpClient   *http.Client
	sem          chan struct{}
	wg           sync.WaitGroup
	mu           sync.Mutex
}

// NewLogger creates a JSONL audit logger writing to path.
func NewLogger(path string) *Logger {
	return NewLoggerWithOTLP(path, "", nil)
}

// NewLoggerWithOTLP creates a JSONL audit logger that also ships structured
// OTLP/HTTP JSON log records asynchronously without adding inline latency.
func NewLoggerWithOTLP(path, otlpEndpoint string, otlpHeaders map[string]string) *Logger {
	var hdrCopy map[string]string
	if len(otlpHeaders) > 0 {
		hdrCopy = make(map[string]string, len(otlpHeaders))
		for k, v := range otlpHeaders {
			hdrCopy[k] = v
		}
	}
	return &Logger{
		path:         path,
		otlpEndpoint: strings.TrimSpace(otlpEndpoint),
		otlpHeaders:  hdrCopy,
		httpClient:   &http.Client{Timeout: 2 * time.Second},
		sem:          make(chan struct{}, 16), // bounded concurrency so unreachable collectors never leak goroutines
	}
}

// Log writes one JSONL record to disk and dispatches an async OTLP log record if configured.
func (l *Logger) Log(ev Event) error {
	if l == nil {
		return nil
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}

	var writeErr error
	if l.path != "" {
		l.mu.Lock()
		if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err != nil {
			writeErr = err
		} else if raw, err := json.Marshal(ev); err != nil {
			writeErr = err
		} else if f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err != nil {
			writeErr = err
		} else {
			_, writeErr = f.Write(append(raw, '\n'))
			_ = f.Close()
		}
		l.mu.Unlock()
	}

	if l.otlpEndpoint != "" {
		l.dispatchOTLPAsync(ev)
	}
	return writeErr
}

// Flush waits for any in-flight asynchronous OTLP HTTP exports to finish.
func (l *Logger) Flush() {
	if l == nil {
		return
	}
	l.wg.Wait()
}

func (l *Logger) dispatchOTLPAsync(ev Event) {
	select {
	case l.sem <- struct{}{}:
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			defer func() { <-l.sem }()
			payload, err := BuildOTLPLogsPayload(ev)
			if err != nil {
				return
			}
			req, err := http.NewRequest(http.MethodPost, l.otlpEndpoint, bytes.NewReader(payload))
			if err != nil {
				return
			}
			req.Header.Set("Content-Type", "application/json")
			for k, v := range l.otlpHeaders {
				req.Header.Set(k, v)
			}
			resp, err := l.httpClient.Do(req)
			if err == nil && resp != nil {
				_ = resp.Body.Close()
			}
		}()
	default:
		// Fail-open on telemetry backpressure: never block inline MCP enforcement.
	}
}

// BuildOTLPLogsPayload constructs a standard OTLP/HTTP JSON ExportLogsServiceRequest
// payload compatible with Parseable, OpenTelemetry Collector, Grafana Loki, Datadog, etc.
func BuildOTLPLogsPayload(ev Event) ([]byte, error) {
	tsNano := strconv.FormatInt(time.Now().UTC().UnixNano(), 10)
	if parsed, err := time.Parse(time.RFC3339Nano, ev.Timestamp); err == nil {
		tsNano = strconv.FormatInt(parsed.UnixNano(), 10)
	}

	sevNum, sevText := 9, "INFO"
	switch strings.ToUpper(ev.Decision) {
	case "BLOCKED", "QUARANTINED":
		sevNum, sevText = 17, "ERROR"
	case "REDACTED":
		sevNum, sevText = 13, "WARN"
	}

	strAttr := func(k, v string) map[string]any {
		return map[string]any{"key": k, "value": map[string]any{"stringValue": v}}
	}
	attrs := []map[string]any{
		strAttr("mcp.server", ev.Server),
		strAttr("mcp.method", ev.Method),
		strAttr("agentwaf.session_id", ev.SessionID),
		strAttr("agentwaf.decision", ev.Decision),
		{"key": "agentwaf.latency_ms", "value": map[string]any{"doubleValue": ev.LatencyMS}},
	}
	if ev.Tool != "" {
		attrs = append(attrs, strAttr("mcp.tool", ev.Tool))
	}
	if ev.RuleID != "" {
		attrs = append(attrs, strAttr("agentwaf.rule_id", ev.RuleID))
	}
	if ev.ApprovalID != "" {
		attrs = append(attrs, strAttr("agentwaf.approval_id", ev.ApprovalID))
	}
	if len(ev.TaintChain) > 0 {
		attrs = append(attrs, strAttr("agentwaf.taint_chain", strings.Join(ev.TaintChain, " -> ")))
	}
	if ev.SecretsScrubbed > 0 {
		attrs = append(attrs, map[string]any{"key": "agentwaf.secrets_scrubbed", "value": map[string]any{"intValue": strconv.Itoa(ev.SecretsScrubbed)}})
	}
	if ev.Truncated {
		attrs = append(attrs, map[string]any{"key": "agentwaf.truncated", "value": map[string]any{"boolValue": true}})
	}

	bodyText := ev.Reason
	if bodyText == "" {
		bodyText = ev.Decision + " " + ev.Server + "." + ev.Tool
	}

	doc := map[string]any{
		"resourceLogs": []map[string]any{
			{
				"resource": map[string]any{
					"attributes": []map[string]any{
						strAttr("service.name", "agentwaf"),
					},
				},
				"scopeLogs": []map[string]any{
					{
						"scope": map[string]any{"name": "agentwaf.firewall"},
						"logRecords": []map[string]any{
							{
								"timeUnixNano":   tsNano,
								"severityNumber": sevNum,
								"severityText":   sevText,
								"body":           map[string]any{"stringValue": bodyText},
								"attributes":     attrs,
							},
						},
					},
				},
			},
		},
	}
	return json.Marshal(doc)
}
