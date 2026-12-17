package audit_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"agentwaf/internal/audit"
)

func TestOTLPExporterShipsStructuredLogsAndHeaders(t *testing.T) {
	var mu sync.Mutex
	var gotBody []byte
	var gotAuth string
	var gotCT string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		gotAuth = r.Header.Get("Authorization")
		gotCT = r.Header.Get("Content-Type")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	logger := audit.NewLoggerWithOTLP(logPath, srv.URL+"/v1/logs", map[string]string{
		"Authorization": "Basic test-token",
	})

	err := logger.Log(audit.Event{
		SessionID:  "sess-otel",
		Server:     "slack",
		Method:     "tools/call",
		Tool:       "post_message",
		Decision:   "BLOCKED",
		RuleID:     "IFC-EXFIL-01",
		Reason:     "Blocked cross-server exfiltration",
		TaintChain: []string{"UNTRUSTED:github.get_issue", "SENSITIVE:filesystem.read_file"},
		LatencyMS:  0.42,
	})
	if err != nil {
		t.Fatalf("Log failed: %v", err)
	}
	logger.Flush()

	mu.Lock()
	defer mu.Unlock()
	if gotAuth != "Basic test-token" {
		t.Fatalf("expected Authorization header, got %q", gotAuth)
	}
	if gotCT != "application/json" {
		t.Fatalf("expected application/json Content-Type, got %q", gotCT)
	}
	var doc map[string]any
	if err := json.Unmarshal(gotBody, &doc); err != nil {
		t.Fatalf("invalid OTLP JSON payload: %v", err)
	}
	rls, ok := doc["resourceLogs"].([]any)
	if !ok || len(rls) != 1 {
		t.Fatalf("expected 1 resourceLogs entry, got: %s", string(gotBody))
	}
	if !containsStr(string(gotBody), "IFC-EXFIL-01") || !containsStr(string(gotBody), "post_message") {
		t.Fatalf("missing expected OTLP attributes in payload: %s", string(gotBody))
	}
}

func TestOTLPExporterFailsOpenWithoutBlockingInlineLatency(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	// Unreachable closed local port — Log() must return immediately (async fail-open)
	logger := audit.NewLoggerWithOTLP(logPath, "http://127.0.0.1:1/v1/logs", nil)

	start := time.Now()
	if err := logger.Log(audit.Event{Server: "github", Method: "tools/call", Tool: "get_issue", Decision: "ALLOW"}); err != nil {
		t.Fatalf("Log failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("Log() blocked on unreachable OTLP endpoint (%v)", elapsed)
	}
	logger.Flush()
}

func containsStr(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
