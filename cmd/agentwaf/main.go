package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"agentwaf/internal/audit"
	"agentwaf/internal/demo"
	"agentwaf/internal/httpproxy"
	"agentwaf/internal/policy"
	"agentwaf/internal/proxy"
	"agentwaf/internal/sandbox"
	"agentwaf/internal/scanner"
	"agentwaf/internal/schemalock"
	"agentwaf/internal/taint"
)

const version = "0.4.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	sub := os.Args[1]
	var err error
	switch sub {
	case "wrap":
		err = cmdWrap(os.Args[2:])
	case "serve":
		err = cmdServe(os.Args[2:])
	case "audit":
		err = cmdAudit(os.Args[2:])
	case "status":
		err = cmdStatus(os.Args[2:])
	case "init":
		err = cmdInit(os.Args[2:])
	case "approve":
		err = cmdApprove(os.Args[2:])
	case "reset":
		err = cmdReset(os.Args[2:])
	case "lock":
		err = cmdLock(os.Args[2:])
	case "tail":
		err = cmdTail(os.Args[2:])
	case "demo":
		err = demo.Run()
	case "version", "--version", "-v":
		fmt.Printf("agentwaf v%s\n", version)
	case "help", "--help", "-h":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", sub)
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "agentwaf error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Print(`AgentWAF — Inline Runtime Firewall for MCP AI Agents

Usage:
  agentwaf audit [paths...] [--json] [--fail-below N]   Scan local IDE MCP configs for security exposures
  agentwaf wrap [flags] -- <mcp-server-cmd> [args...]   Wrap a stdio MCP server (--sandbox, --scrub-env)
  agentwaf serve --upstream <URL> [flags]               Run Streamable HTTP / SSE MCP reverse proxy
  agentwaf status                                       Show active sessions, taint labels & pinned tools
  agentwaf init <path-to-mcp.json>                      Auto-wrap servers in an MCP config file
  agentwaf approve <req_id>                             Approve a quarantined tool call once
  agentwaf reset [--session ID]                         Clear taint labels for a session
  agentwaf lock [list | reset <server>]                 Inspect or reset SHA-256 tool schema pins
  agentwaf tail [-n 20]                                 View recent JSONL firewall audit events
  agentwaf demo                                         Run live prompt-injection & rug-pull demo
  agentwaf version                                      Print version
`)
}

func cmdWrap(args []string) error {
	dashIdx := -1
	for i, a := range args {
		if a == "--" {
			dashIdx = i
			break
		}
	}
	if dashIdx == -1 || dashIdx+1 >= len(args) {
		return fmt.Errorf("usage: agentwaf wrap [--server NAME] [--session ID] [--policy FILE] [--sandbox off|auto|macos|docker] [--no-net] -- <cmd> [args...]")
	}

	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	serverName := fs.String("server", "", "Logical MCP server name (default: inferred from command)")
	sessionID := fs.String("session", "default", "Shared session ID for cross-server taint tracking")
	policyPath := fs.String("policy", ".agentwaf.yml", "Path to YAML policy file")
	sbMode := fs.String("sandbox", "off", "OS process sandbox mode: off | auto | macos | docker")
	noNet := fs.Bool("no-net", false, "Disable outbound OS networking inside sandboxed child server")
	scrubEnv := fs.Bool("scrub-env", false, "Strip ambient shell credentials (SSH_AUTH_SOCK, AWS_*, etc.) before spawning child")
	allowEnv := fs.String("allow-env", "", "Comma-separated env var names or PREFIX_* allowed when --scrub-env is active")
	allowDir := fs.String("allow-dir", "", "Workspace directory to mount when --sandbox=docker")
	dockerImg := fs.String("docker-image", "node:22-alpine", "Docker image when --sandbox=docker")
	if err := fs.Parse(args[:dashIdx]); err != nil {
		return err
	}

	upstreamCmd := args[dashIdx+1]
	upstreamArgs := args[dashIdx+2:]

	srv := *serverName
	if srv == "" {
		srv = filepath.Base(upstreamCmd)
		if len(upstreamArgs) > 0 {
			for _, a := range upstreamArgs {
				if !strings.HasPrefix(a, "-") {
					srv = filepath.Base(a)
					break
				}
			}
		}
	}

	pol, err := policy.Load(*policyPath)
	if err != nil {
		return err
	}
	fw, err := proxy.NewFirewall(pol, srv, *sessionID)
	if err != nil {
		return err
	}
	var envAllow []string
	if strings.TrimSpace(*allowEnv) != "" {
		for _, part := range strings.Split(*allowEnv, ",") {
			if p := strings.TrimSpace(part); p != "" {
				envAllow = append(envAllow, p)
			}
		}
	}
	sbCfg := sandbox.Config{
		Mode:         sandbox.Mode(strings.ToLower(*sbMode)),
		NoNetwork:    *noNet,
		ScrubEnv:     *scrubEnv,
		EnvAllowlist: envAllow,
		AllowDir:     *allowDir,
		DockerImage:  *dockerImg,
	}
	return fw.WrapCommandWithSandbox(sbCfg, upstreamCmd, upstreamArgs)
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listenAddr := fs.String("listen", "127.0.0.1:8787", "Local address to bind HTTP/SSE MCP proxy")
	upstreamURL := fs.String("upstream", "", "Upstream Streamable HTTP / SSE MCP server URL (required)")
	serverName := fs.String("server", "remote-mcp", "Logical MCP server name")
	sessionID := fs.String("session", "default", "Shared session ID for cross-transport taint tracking")
	policyPath := fs.String("policy", ".agentwaf.yml", "Path to YAML policy file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*upstreamURL) == "" {
		return fmt.Errorf("usage: agentwaf serve --upstream https://mcp.example.com/mcp [--listen 127.0.0.1:8787] [--server NAME] [--session ID]")
	}

	pol, err := policy.Load(*policyPath)
	if err != nil {
		return err
	}
	fw, err := proxy.NewFirewall(pol, *serverName, *sessionID)
	if err != nil {
		return err
	}
	srv, err := httpproxy.NewServer(fw, *upstreamURL)
	if err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "AgentWAF v%s HTTP/SSE proxy listening on http://%s -> %s (server=%s session=%s)\n",
		version, *listenAddr, *upstreamURL, *serverName, *sessionID)
	return http.ListenAndServe(*listenAddr, srv.Handler())
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	policyPath := fs.String("policy", ".agentwaf.yml", "Path to YAML policy file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pol, err := policy.Load(*policyPath)
	if err != nil {
		return err
	}

	lf, _ := schemalock.Load(pol.LockfilePath)
	eng := taint.NewEngine(pol.SessionStateDir)
	sessions, _ := eng.ListSessions()

	totalTools := 0
	for _, tools := range lf.Servers {
		totalTools += len(tools)
	}

	fmt.Printf("AgentWAF v%s Status\n", version)
	fmt.Println("------------------------------------------------------------")
	fmt.Printf("  Schema Lock Mode : %s (%d server(s), %d pinned tool(s))\n", pol.SchemaLockMode, len(lf.Servers), totalTools)
	fmt.Printf("  Sandbox Backend  : auto -> %s\n", sandbox.ResolveMode(sandbox.ModeAuto))
	fmt.Printf("  Active Sessions  : %d\n", len(sessions))

	for _, st := range sessions {
		var labels []string
		for k, v := range st.Labels {
			if v {
				labels = append(labels, string(k))
			}
		}
		sort.Strings(labels)
		lblStr := "CLEAN"
		if len(labels) > 0 {
			lblStr = strings.Join(labels, ", ")
		}
		pending := 0
		for _, ap := range st.Approvals {
			if !ap.Approved {
				pending++
			}
		}
		fmt.Printf("    - session=%-14s taint=[%s]  pending_approvals=%d\n", st.SessionID, lblStr, pending)
		for _, ap := range st.Approvals {
			if !ap.Approved {
				fmt.Printf("        * %s -> %s.%s (approve with: agentwaf approve %s)\n", ap.ID, ap.Server, ap.Tool, ap.ID)
			}
		}
	}

	// Count audit summary
	allowed, blocked, redacted := 0, 0, 0
	if f, err := os.Open(pol.AuditLogPath); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var ev audit.Event
			if json.Unmarshal(sc.Bytes(), &ev) == nil {
				switch ev.Decision {
				case "ALLOW":
					allowed++
				case "BLOCKED":
					blocked++
				case "REDACTED":
					redacted++
				}
			}
		}
	}
	fmt.Printf("  Audit Counters   : ALLOW=%d  BLOCKED=%d  REDACTED=%d\n", allowed, blocked, redacted)
	return nil
}

func cmdInit(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: agentwaf init <path-to-mcp-config.json>")
	}
	cfgPath := args[0]
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", cfgPath, err)
	}

	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("parse JSON %s: %w", cfgPath, err)
	}
	servers, ok := doc["mcpServers"].(map[string]any)
	if !ok {
		return fmt.Errorf("no 'mcpServers' object found in %s", cfgPath)
	}

	backupPath := cfgPath + ".bak"
	if err := os.WriteFile(backupPath, raw, 0o600); err != nil {
		return fmt.Errorf("write backup %s: %w", backupPath, err)
	}

	wrappedCount := 0
	for name, entry := range servers {
		srvMap, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		cmdStr, _ := srvMap["command"].(string)
		if cmdStr == "" || filepath.Base(cmdStr) == "agentwaf" {
			continue
		}
		newArgs := []any{"wrap", "--server", name, "--", cmdStr}
		if oldArgs, ok := srvMap["args"].([]any); ok {
			newArgs = append(newArgs, oldArgs...)
		}
		srvMap["command"] = "agentwaf"
		srvMap["args"] = newArgs
		wrappedCount++
	}

	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(cfgPath, append(out, '\n'), 0o600); err != nil {
		return err
	}
	fmt.Printf("Wrapped %d MCP server(s) in %s (backup saved to %s)\n", wrappedCount, cfgPath, backupPath)
	return nil
}

func cmdApprove(args []string) error {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	policyPath := fs.String("policy", ".agentwaf.yml", "Path to policy file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: agentwaf approve <req_id>")
	}
	pol, err := policy.Load(*policyPath)
	if err != nil {
		return err
	}
	eng := taint.NewEngine(pol.SessionStateDir)
	ap, err := eng.Approve(fs.Arg(0))
	if err != nil {
		return err
	}
	fmt.Printf("Approved one-time call %s (%s.%s) in session %q\n", ap.ID, ap.Server, ap.Tool, ap.SessionID)
	return nil
}

func cmdReset(args []string) error {
	fs := flag.NewFlagSet("reset", flag.ContinueOnError)
	sessionID := fs.String("session", "default", "Session ID to reset")
	policyPath := fs.String("policy", ".agentwaf.yml", "Path to policy file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pol, err := policy.Load(*policyPath)
	if err != nil {
		return err
	}
	eng := taint.NewEngine(pol.SessionStateDir)
	if err := eng.Reset(*sessionID); err != nil {
		return err
	}
	fmt.Printf("Reset taint state for session %q\n", *sessionID)
	return nil
}

func cmdLock(args []string) error {
	pol, err := policy.Load(".agentwaf.yml")
	if err != nil {
		return err
	}
	lf, err := schemalock.Load(pol.LockfilePath)
	if err != nil {
		return err
	}
	action := "list"
	if len(args) > 0 {
		action = args[0]
	}
	switch action {
	case "list":
		if len(lf.Servers) == 0 {
			fmt.Println("No pinned MCP tools yet.")
			return nil
		}
		for srv, tools := range lf.Servers {
			fmt.Printf("Server: %s (%d pinned tool(s))\n", srv, len(tools))
			for name, pin := range tools {
				fmt.Printf("  - %-28s sha256:%s\n", name, pin.SHA256[:12])
			}
		}
	case "reset":
		if len(args) < 2 {
			return fmt.Errorf("usage: agentwaf lock reset <server>")
		}
		lf.ResetServer(args[1])
		if err := lf.Save(pol.LockfilePath); err != nil {
			return err
		}
		fmt.Printf("Cleared pinned schema hashes for server %q\n", args[1])
	default:
		return fmt.Errorf("unknown lock action %q (expected list or reset)", action)
	}
	return nil
}

func cmdTail(args []string) error {
	fs := flag.NewFlagSet("tail", flag.ContinueOnError)
	limit := fs.Int("n", 20, "Number of recent audit events to print")
	policyPath := fs.String("policy", ".agentwaf.yml", "Path to policy file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pol, err := policy.Load(*policyPath)
	if err != nil {
		return err
	}
	f, err := os.Open(pol.AuditLogPath)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Println("No audit events recorded yet.")
			return nil
		}
		return err
	}
	defer f.Close()

	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	start := 0
	if len(lines) > *limit {
		start = len(lines) - *limit
	}
	for _, ln := range lines[start:] {
		fmt.Println(ln)
	}
	return nil
}

func cmdAudit(args []string) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "Output audit results as JSON (CI-friendly)")
	failBelow := fs.Int("fail-below", 0, "Exit non-zero if any audited config scores below this threshold (0 = disabled)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	paths := fs.Args()
	autoDiscovered := false
	if len(paths) == 0 {
		autoDiscovered = true
		paths = scanner.DiscoverDefaultConfigs()
		if len(paths) == 0 {
			fmt.Println("AgentWAF Audit: No local MCP config files found (.mcp.json, Cursor, Claude Desktop, Windsurf).")
			fmt.Println("Pass an explicit path instead: agentwaf audit path/to/.mcp.json")
			return nil
		}
	}

	var reports []*scanner.ConfigReport
	for _, p := range paths {
		rep, err := scanner.AuditFile(p)
		if err != nil {
			if autoDiscovered {
				// Skip files like ~/.claude.json that exist for IDE state but have no mcpServers key.
				continue
			}
			return err
		}
		reports = append(reports, rep)
	}

	if len(reports) == 0 {
		fmt.Println("AgentWAF Audit: Found local config file(s), but none contained an \"mcpServers\" or \"servers\" block.")
		return nil
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(reports); err != nil {
			return err
		}
	} else {
		fmt.Printf("AgentWAF v%s Local MCP Security Audit\n", version)
		fmt.Println("======================================================================")
		for _, rep := range reports {
			trifecta := "NO"
			if rep.HasToxicTrifecta {
				trifecta = fmt.Sprintf("YES (untrusted=%s + sensitive=%s + sink=%s)",
					strings.Join(rep.UntrustedServers, ","),
					strings.Join(rep.SensitiveServers, ","),
					strings.Join(rep.SinkServers, ","),
				)
			}
			fmt.Printf("\nFile:   %s\n", rep.Path)
			fmt.Printf("Score:  %d / 100  (Grade: %s)  |  Servers: %d\n", rep.Score, rep.Grade, rep.TotalServers)
			fmt.Printf("Risks:  Unpinned npx/uvx=%d  |  Plaintext Secrets=%d  |  Unsandboxed stdio=%d\n",
				rep.UnpinnedCount, rep.PlaintextSecrets, rep.UnsandboxedStdio)
			fmt.Printf("Toxic Trifecta: %s\n", trifecta)
			for _, srv := range rep.Servers {
				badgeStr := ""
				if len(srv.Badges) > 0 {
					badgeStr = " [" + strings.Join(srv.Badges, ", ") + "]"
				}
				fmt.Printf("  - %s%s\n", srv.Name, badgeStr)
				for _, iss := range srv.Issues {
					fmt.Printf("      * %s\n", iss)
				}
			}
			if rep.Score < 92 {
				fmt.Printf("  Fix:  agentwaf init %s\n", rep.Path)
			}
		}
		fmt.Println("\n======================================================================")
		fmt.Println("Tip: Browser-local grader -> https://vivekparikh-ideas.github.io/agentwaf/")
	}

	if *failBelow > 0 {
		for _, rep := range reports {
			if rep.Score < *failBelow {
				return fmt.Errorf("%s scored %d/100 (below --fail-below %d)", rep.Path, rep.Score, *failBelow)
			}
		}
	}
	return nil
}
