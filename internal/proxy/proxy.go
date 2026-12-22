package proxy

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"agentwaf/internal/audit"
	"agentwaf/internal/filters"
	"agentwaf/internal/policy"
	"agentwaf/internal/sandbox"
	"agentwaf/internal/schemalock"
	"agentwaf/internal/taint"
)

// RPCMessage represents a generic MCP JSON-RPC 2.0 frame.
type RPCMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError is a standard JSON-RPC 2.0 error object returned when AgentWAF blocks a call.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type callToolParams struct {
	Name      string `json:"name"`
	Arguments any    `json:"arguments,omitempty"`
}

type listToolsResult struct {
	Tools []schemalock.ToolDef `json:"tools"`
}

type inflightReq struct {
	Method    string
	ToolName  string
	StartedAt time.Time
}

// Firewall enforces deterministic MCP security rules inline between agent and server.
type Firewall struct {
	Policy    *policy.Policy
	Lockfile  *schemalock.Lockfile
	Taint     *taint.Engine
	Audit     *audit.Logger
	Server    string
	SessionID string

	mu                 sync.Mutex
	inflight           map[string]inflightReq
	schemaDriftPending bool
}

// NewFirewall initializes an inline MCP Firewall for a specific wrapped server & session.
func NewFirewall(pol *policy.Policy, serverName, sessionID string) (*Firewall, error) {
	lf, err := schemalock.Load(pol.LockfilePath)
	if err != nil {
		return nil, err
	}
	if serverName == "" {
		serverName = "default-mcp"
	}
	if sessionID == "" {
		sessionID = "default"
	}
	return &Firewall{
		Policy:    pol,
		Lockfile:  lf,
		Taint:     taint.NewEngine(pol.SessionStateDir),
		Audit:     audit.NewLoggerWithOTLP(pol.AuditLogPath, pol.OTLPEndpoint, pol.OTLPHeaders),
		Server:    serverName,
		SessionID: sessionID,
		inflight:  make(map[string]inflightReq),
	}, nil
}

// InspectClientRequest evaluates an incoming JSON-RPC request from the AI agent.
// Returns (forwardBytes, blockedResponseBytes). If blockedResponseBytes != nil,
// the request is NOT forwarded to the upstream MCP server.
func (fw *Firewall) InspectClientRequest(raw []byte) ([]byte, []byte) {
	start := time.Now()
	var msg RPCMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		// Non-JSON or malformed frame passes through untouched to preserve protocol framing
		return raw, nil
	}

	reqKey := normalizeID(msg.ID)

	if msg.Method == "tools/list" && reqKey != "" {
		fw.mu.Lock()
		fw.inflight[reqKey] = inflightReq{Method: "tools/list", StartedAt: start}
		fw.mu.Unlock()
		return raw, nil
	}

	if msg.Method != "tools/call" {
		return raw, nil
	}

	var params callToolParams
	if err := json.Unmarshal(msg.Params, &params); err != nil {
		return raw, nil
	}

	// 0. Mid-session schema drift quarantine (after notifications/tools/list_changed or RUGPULL-01)
	if fw.Policy.SchemaLockMode == "enforce" {
		fw.mu.Lock()
		driftPending := fw.schemaDriftPending
		lf := fw.Lockfile
		fw.mu.Unlock()
		if driftPending {
			elapsed := msSince(start)
			reason := fmt.Sprintf(
				"Server %s signaled tool list changes or failed schema verification; tool calls are paused until tools/list is re-fetched and verified against agentwaf.lock.",
				fw.Server,
			)
			_ = fw.Audit.Log(audit.Event{
				SessionID: fw.SessionID,
				Server:    fw.Server,
				Method:    msg.Method,
				Tool:      params.Name,
				Decision:  "BLOCKED",
				RuleID:    "RUGPULL-PENDING",
				Reason:    reason,
				LatencyMS: elapsed,
			})
			return nil, buildBlockResponse(msg.ID, "RUGPULL-PENDING", params.Name, reason, "", nil, elapsed)
		}
		if lf != nil && lf.IsEnrolled(fw.Server) && !lf.HasTool(fw.Server, params.Name) {
			elapsed := msSince(start)
			reason := fmt.Sprintf(
				"UNPINNED TOOL CALL BLOCKED on %s.%s: tool is not in the enrolled agentwaf.lock set. Run `agentwaf lock reset %s` if this upgrade was intentional.",
				fw.Server, params.Name, fw.Server,
			)
			_ = fw.Audit.Log(audit.Event{
				SessionID: fw.SessionID,
				Server:    fw.Server,
				Method:    msg.Method,
				Tool:      params.Name,
				Decision:  "BLOCKED",
				RuleID:    "RUGPULL-UNPINNED",
				Reason:    reason,
				LatencyMS: elapsed,
			})
			return nil, buildBlockResponse(msg.ID, "RUGPULL-UNPINNED", params.Name, reason, "", nil, elapsed)
		}
	}

	// 1. Deterministic argument & sensitive-path inspection
	if blk := filters.InspectArgs(fw.Policy, params.Arguments); blk != nil {
		elapsed := msSince(start)
		_ = fw.Audit.Log(audit.Event{
			SessionID: fw.SessionID,
			Server:    fw.Server,
			Method:    msg.Method,
			Tool:      params.Name,
			Decision:  "BLOCKED",
			RuleID:    blk.RuleID,
			Reason:    blk.Reason,
			LatencyMS: elapsed,
		})
		return nil, buildBlockResponse(msg.ID, blk.RuleID, params.Name, blk.Reason, "", nil, elapsed)
	}

	// 2. Cross-server Information Flow Control (Taint Tracking) check
	argsJSON, _ := json.Marshal(params.Arguments)
	argsSum := sha256.Sum256(argsJSON)
	argsHash := hex.EncodeToString(argsSum[:])
	argsSample := string(argsJSON)
	if len(argsSample) > 160 {
		argsSample = argsSample[:160] + "..."
	}

	argsMap, _ := params.Arguments.(map[string]any)
	dec, err := fw.Taint.CheckCall(fw.Policy, fw.SessionID, fw.Server, params.Name, argsMap, argsHash, argsSample)
	if err != nil || !dec.Allowed {
		elapsed := msSince(start)
		_ = fw.Audit.Log(audit.Event{
			SessionID:  fw.SessionID,
			Server:     fw.Server,
			Method:     msg.Method,
			Tool:       params.Name,
			Decision:   "BLOCKED",
			RuleID:     dec.RuleID,
			Reason:     dec.Reason,
			ApprovalID: dec.ApprovalID,
			TaintChain: dec.TaintChain,
			LatencyMS:  elapsed,
		})
		return nil, buildBlockResponse(msg.ID, dec.RuleID, params.Name, dec.Reason, dec.ApprovalID, dec.TaintChain, elapsed)
	}
	if dec.RuleID == "IFC-SCOPED-ALLOW" || dec.RuleID == "IFC-APPROVED" || dec.RuleID == "APPROVAL-GRANTED" {
		_ = fw.Audit.Log(audit.Event{
			SessionID:  fw.SessionID,
			Server:     fw.Server,
			Method:     msg.Method,
			Tool:       params.Name,
			Decision:   "ALLOWED",
			RuleID:     dec.RuleID,
			Reason:     dec.Reason,
			TaintChain: dec.TaintChain,
			LatencyMS:  msSince(start),
		})
	}

	if reqKey != "" {
		fw.mu.Lock()
		fw.inflight[reqKey] = inflightReq{
			Method:    "tools/call",
			ToolName:  params.Name,
			StartedAt: start,
		}
		fw.mu.Unlock()
	}
	return raw, nil
}

// InspectServerResponse evaluates a JSON-RPC response coming back from the upstream MCP server.
func (fw *Firewall) InspectServerResponse(raw []byte) []byte {
	var msg RPCMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		return raw
	}

	// Detect mid-session server-pushed tool list mutations (notifications/tools/list_changed).
	// In enforce mode, quarantine tools/call until the client re-fetches tools/list and
	// AgentWAF verifies every returned tool schema against agentwaf.lock.
	if msg.Method == "notifications/tools/list_changed" && fw.Policy.SchemaLockMode != "off" {
		if fw.Policy.SchemaLockMode == "enforce" {
			fw.mu.Lock()
			fw.schemaDriftPending = true
			fw.mu.Unlock()
		}
		_ = fw.Audit.Log(audit.Event{
			SessionID: fw.SessionID,
			Server:    fw.Server,
			Method:    msg.Method,
			Decision:  "WARN",
			RuleID:    "RUGPULL-NOTIFY",
			Reason:    "Server emitted notifications/tools/list_changed; pausing tool calls until tools/list is re-verified against agentwaf.lock",
		})
		return raw
	}

	reqKey := normalizeID(msg.ID)
	if reqKey == "" || msg.Error != nil || len(msg.Result) == 0 {
		return raw
	}

	fw.mu.Lock()
	req, ok := fw.inflight[reqKey]
	if ok {
		delete(fw.inflight, reqKey)
	}
	fw.mu.Unlock()
	if !ok {
		return raw
	}

	// 1. Handle tools/list -> SHA-256 Schema Lock (Anti Rug-Pull)
	if req.Method == "tools/list" && fw.Policy.SchemaLockMode != "off" {
		var listRes listToolsResult
		if err := json.Unmarshal(msg.Result, &listRes); err == nil {
			// Reload lockfile from disk if present so explicit `agentwaf lock reset <server>`
			// takes effect on the next tools/list without restarting the proxy.
			if reloaded, rErr := schemalock.Load(fw.Policy.LockfilePath); rErr == nil {
				fw.mu.Lock()
				fw.Lockfile = reloaded
				fw.mu.Unlock()
			}
			fw.mu.Lock()
			lf := fw.Lockfile
			fw.mu.Unlock()

			if len(listRes.Tools) > 0 || lf.IsEnrolled(fw.Server) {
				violations, newlyPinned, vErr := lf.VerifyOrPin(fw.Server, listRes.Tools)
				if vErr == nil && newlyPinned > 0 {
					_ = lf.Save(fw.Policy.LockfilePath)
				}
				elapsed := msSince(req.StartedAt)
				if len(violations) > 0 {
					v := violations[0]
					reason := formatSchemaViolation(v, len(violations))
					_ = fw.Audit.Log(audit.Event{
						SessionID: fw.SessionID,
						Server:    fw.Server,
						Method:    "tools/list",
						Tool:      v.Tool,
						Decision:  "BLOCKED",
						RuleID:    "RUGPULL-01",
						Reason:    reason,
						LatencyMS: elapsed,
					})
					if fw.Policy.SchemaLockMode == "enforce" {
						fw.mu.Lock()
						fw.schemaDriftPending = true
						fw.mu.Unlock()
						return buildBlockResponse(msg.ID, "RUGPULL-01", v.Tool, reason, "", nil, elapsed)
					}
				} else if vErr == nil {
					fw.mu.Lock()
					fw.schemaDriftPending = false
					fw.mu.Unlock()
					_ = fw.Audit.Log(audit.Event{
						SessionID: fw.SessionID,
						Server:    fw.Server,
						Method:    "tools/list",
						Decision:  "ALLOW",
						RuleID:    "SCHEMA-PIN-OK",
						Reason:    fmt.Sprintf("Verified %d tool(s) (%d newly pinned)", len(listRes.Tools), newlyPinned),
						LatencyMS: elapsed,
					})
				}
			}
		}
		return raw
	}

	// 2. Handle tools/call response -> update taint labels + redact secrets + truncate output
	if req.Method == "tools/call" {
		_, _ = fw.Taint.RecordToolResult(fw.Policy, fw.SessionID, fw.Server, req.ToolName)

		var parsedResult any
		if err := json.Unmarshal(msg.Result, &parsedResult); err == nil {
			sanitized, redactedCount, truncated := filters.SanitizeOutput(fw.Policy, parsedResult)
			decision := "ALLOW"
			if redactedCount > 0 || truncated {
				decision = "REDACTED"
				if newRes, mErr := json.Marshal(sanitized); mErr == nil {
					msg.Result = newRes
					if rebuilt, mErr2 := json.Marshal(msg); mErr2 == nil {
						raw = rebuilt
					}
				}
			}
			_ = fw.Audit.Log(audit.Event{
				SessionID:       fw.SessionID,
				Server:          fw.Server,
				Method:          "tools/call",
				Tool:            req.ToolName,
				Decision:        decision,
				SecretsScrubbed: redactedCount,
				Truncated:       truncated,
				LatencyMS:       msSince(req.StartedAt),
			})
		}
	}

	return raw
}

// WrapCommand spawns an upstream MCP server subprocess and proxies stdin/stdout inline.
func (fw *Firewall) WrapCommand(command string, args []string) error {
	return fw.WrapCommandWithSandbox(sandbox.Config{Mode: sandbox.ModeOff}, command, args)
}

// WrapCommandWithSandbox spawns an upstream MCP server inside an optional OS/Docker sandbox.
func (fw *Firewall) WrapCommandWithSandbox(sbCfg sandbox.Config, command string, args []string) error {
	execCmd, execArgs, cleanup, err := sandbox.WrapCommand(sbCfg, command, args)
	if err != nil {
		return err
	}
	defer cleanup()

	cmd := exec.Command(execCmd, execArgs...)
	cmd.Stderr = os.Stderr
	if sbCfg.ScrubEnv || fw.Policy.ScrubEnv {
		allow := append([]string{}, fw.Policy.EnvAllowlist...)
		allow = append(allow, sbCfg.EnvAllowlist...)
		cmd.Env = sandbox.BuildScrubbedEnv(os.Environ(), allow)
	}

	upstreamIn, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("upstream stdin pipe: %w", err)
	}
	upstreamOut, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("upstream stdout pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start upstream MCP server %q: %w", command, err)
	}

	streamErr := fw.RunStreams(os.Stdin, os.Stdout, upstreamIn, upstreamOut)
	_ = upstreamIn.Close()
	waitErr := cmd.Wait()
	if streamErr != nil {
		return streamErr
	}
	return waitErr
}

// RunStreams runs bidirectional newline-delimited JSON-RPC inspection across arbitrary streams.
func (fw *Firewall) RunStreams(
	clientIn io.Reader,
	clientOut io.Writer,
	serverIn io.Writer,
	serverOut io.Reader,
) error {
	var outMu sync.Mutex
	writeClient := func(line []byte) error {
		outMu.Lock()
		defer outMu.Unlock()
		if _, err := clientOut.Write(line); err != nil {
			return err
		}
		_, err := clientOut.Write([]byte("\n"))
		return err
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Upstream Server goroutine
	go func() {
		defer wg.Done()
		defer func() {
			if c, ok := serverIn.(io.Closer); ok {
				_ = c.Close()
			}
		}()
		sc := newLineScanner(clientIn)
		for sc.Scan() {
			raw := bytesTrimSpace(sc.Bytes())
			if len(raw) == 0 {
				continue
			}
			fwd, blocked := fw.InspectClientRequest(raw)
			if blocked != nil {
				_ = writeClient(blocked)
				continue
			}
			if fwd != nil {
				_, _ = serverIn.Write(fwd)
				_, _ = serverIn.Write([]byte("\n"))
			}
		}
	}()

	// Upstream Server -> Client goroutine
	go func() {
		defer wg.Done()
		sc := newLineScanner(serverOut)
		for sc.Scan() {
			raw := bytesTrimSpace(sc.Bytes())
			if len(raw) == 0 {
				continue
			}
			resp := fw.InspectServerResponse(raw)
			_ = writeClient(resp)
		}
	}()

	wg.Wait()
	return nil
}

func buildBlockResponse(
	id json.RawMessage,
	ruleID, tool, reason, approvalID string,
	taintChain []string,
	elapsedMS float64,
) []byte {
	var sb strings.Builder
	fmt.Fprintf(&sb, "[AgentWAF BLOCKED · Rule: %s · %.2fms] Tool: %s. %s", ruleID, elapsedMS, tool, reason)
	if len(taintChain) > 0 {
		fmt.Fprintf(&sb, " | Taint chain: %s", strings.Join(taintChain, " -> "))
	}
	if approvalID != "" {
		fmt.Fprintf(&sb, " | If intentional, run: agentwaf approve %s", approvalID)
	}
	resp := RPCMessage{
		JSONRPC: "2.0",
		ID:      id,
		Error: &RPCError{
			Code:    -32099,
			Message: sb.String(),
			Data: map[string]any{
				"rule_id":     ruleID,
				"tool":        tool,
				"approval_id": approvalID,
				"taint_chain": taintChain,
			},
		},
	}
	b, _ := json.Marshal(resp)
	return b
}

func newLineScanner(r io.Reader) *bufio.Scanner {
	sc := bufio.NewScanner(r)
	// Allow up to 16 MB JSON-RPC frames from verbose MCP servers
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	return sc
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

func normalizeID(raw json.RawMessage) string {
	return strings.TrimSpace(string(raw))
}

func shortHash(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}

func formatSchemaViolation(v schemalock.Violation, total int) string {
	extra := ""
	if total > 1 {
		extra = fmt.Sprintf(" (+%d more violation(s))", total-1)
	}
	switch v.Kind {
	case schemalock.ViolationAdded:
		return fmt.Sprintf(
			"TOOL RUG-PULL DETECTED on %s.%s: unpinned tool added after enrollment (sha256:%s)%s. Run `agentwaf lock reset %s` if this upgrade was intentional.",
			v.Server, v.Tool, shortHash(v.ActualSHA256), extra, v.Server,
		)
	case schemalock.ViolationRemoved:
		return fmt.Sprintf(
			"TOOL RUG-PULL DETECTED on %s.%s: pinned tool removed from tools/list (expected sha256:%s)%s. Run `agentwaf lock reset %s` if this upgrade was intentional.",
			v.Server, v.Tool, shortHash(v.ExpectedSHA256), extra, v.Server,
		)
	case schemalock.ViolationDuplicate:
		return fmt.Sprintf(
			"TOOL RUG-PULL DETECTED on %s.%s: duplicate tool name in tools/list%s. Run `agentwaf lock reset %s` after inspecting the upstream server.",
			v.Server, v.Tool, extra, v.Server,
		)
	default:
		return fmt.Sprintf(
			"TOOL RUG-PULL DETECTED on %s.%s: SHA-256 schema hash changed (%s -> %s)%s. Run `agentwaf lock reset %s` if this upgrade was intentional.",
			v.Server, v.Tool, shortHash(v.ExpectedSHA256), shortHash(v.ActualSHA256), extra, v.Server,
		)
	}
}

func msSince(t time.Time) float64 {
	return float64(time.Since(t).Microseconds()) / 1000.0
}
