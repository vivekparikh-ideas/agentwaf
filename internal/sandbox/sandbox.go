package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// Mode controls OS-level process isolation applied to wrapped MCP child processes.
type Mode string

const (
	ModeOff    Mode = "off"
	ModeAuto   Mode = "auto"
	ModeMacOS  Mode = "macos"
	ModeDocker Mode = "docker"
)

// Config configures sandbox isolation for an upstream stdio MCP server.
type Config struct {
	Mode        Mode
	NoNetwork   bool     // Block all outbound OS network sockets from the child server
	AllowDir    string   // Workspace directory allowed for container mount (docker mode)
	DockerImage string   // Container image for docker sandbox mode (default: node:22-alpine)
	DeniedPaths []string // Sensitive host directories blocked at the OS layer (macOS Seatbelt)
}

// DefaultSensitiveHostPaths lists high-value user credential directories blocked at OS level.
func DefaultSensitiveHostPaths() []string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}
	return []string{
		filepath.Join(home, ".ssh"),
		filepath.Join(home, ".aws"),
		filepath.Join(home, ".gnupg"),
		filepath.Join(home, ".kube"),
		filepath.Join(home, ".docker"),
		filepath.Join(home, ".netrc"),
		filepath.Join(home, ".npmrc"),
	}
}

// ResolveMode resolves ModeAuto to the best locally available isolation backend.
func ResolveMode(m Mode) Mode {
	if m == "" || m == ModeOff {
		return ModeOff
	}
	if m != ModeAuto {
		return m
	}
	if runtime.GOOS == "darwin" {
		if _, err := exec.LookPath("sandbox-exec"); err == nil {
			return ModeMacOS
		}
	}
	if _, err := exec.LookPath("docker"); err == nil {
		return ModeDocker
	}
	return ModeOff
}

// BuildSeatbeltProfile generates a macOS Seatbelt (.sb) profile that denies OS-level
// access to sensitive credential directories and optionally disables outbound networking.
func BuildSeatbeltProfile(cfg Config) string {
	var sb strings.Builder
	sb.WriteString("(version 1)\n")
	sb.WriteString("(allow default)\n")

	denied := cfg.DeniedPaths
	if len(denied) == 0 {
		denied = DefaultSensitiveHostPaths()
	}
	seen := make(map[string]bool)
	addDeny := func(path string) {
		clean := filepath.Clean(path)
		if clean == "" || clean == "." || clean == "/" || seen[clean] {
			return
		}
		seen[clean] = true
		escaped := strings.ReplaceAll(clean, `"`, `\"`)
		sb.WriteString(fmt.Sprintf("(deny file-read* file-write* (subpath %q))\n", escaped))
		sb.WriteString(fmt.Sprintf("(deny file-read* file-write* (literal %q))\n", escaped))
	}
	for _, p := range denied {
		addDeny(p)
		if resolved, err := filepath.EvalSymlinks(p); err == nil && resolved != "" {
			addDeny(resolved)
		}
	}

	if cfg.NoNetwork {
		sb.WriteString("(deny network-outbound)\n")
		sb.WriteString("(deny network-inbound)\n")
	}
	return sb.String()
}

// BuildDockerArgs constructs locked-down ephemeral Docker invocation arguments.
func BuildDockerArgs(cfg Config, command string, args []string) []string {
	img := cfg.DockerImage
	if img == "" {
		img = "node:22-alpine"
	}
	dArgs := []string{
		"run", "--rm", "-i",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		"--pids-limit=128",
		"--memory=512m",
	}
	if cfg.NoNetwork {
		dArgs = append(dArgs, "--network=none")
	}
	if cfg.AllowDir != "" {
		abs, err := filepath.Abs(cfg.AllowDir)
		if err == nil {
			dArgs = append(dArgs, "-v", fmt.Sprintf("%s:/workspace", abs), "-w", "/workspace")
		}
	}
	dArgs = append(dArgs, img, command)
	dArgs = append(dArgs, args...)
	return dArgs
}

// WrapCommand rewrites (command, args) to run inside the configured OS sandbox.
// Returns (wrappedCmd, wrappedArgs, cleanupFunc, error).
func WrapCommand(cfg Config, command string, args []string) (string, []string, func(), error) {
	noop := func() {}
	resolved := ResolveMode(cfg.Mode)
	switch resolved {
	case ModeOff:
		return command, args, noop, nil

	case ModeMacOS:
		if _, err := exec.LookPath("sandbox-exec"); err != nil {
			return "", nil, noop, fmt.Errorf("macos sandbox requires sandbox-exec: %w", err)
		}
		profile := BuildSeatbeltProfile(cfg)
		f, err := os.CreateTemp("", "agentwaf-seatbelt-*.sb")
		if err != nil {
			return "", nil, noop, fmt.Errorf("create seatbelt profile: %w", err)
		}
		if _, err := f.WriteString(profile); err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			return "", nil, noop, err
		}
		_ = f.Close()
		cleanup := func() { _ = os.Remove(f.Name()) }
		wrappedArgs := append([]string{"-f", f.Name(), command}, args...)
		return "sandbox-exec", wrappedArgs, cleanup, nil

	case ModeDocker:
		if _, err := exec.LookPath("docker"); err != nil {
			return "", nil, noop, fmt.Errorf("docker sandbox requires docker CLI: %w", err)
		}
		return "docker", BuildDockerArgs(cfg, command, args), noop, nil

	default:
		return "", nil, noop, fmt.Errorf("unsupported sandbox mode %q (use off, auto, macos, or docker)", cfg.Mode)
	}
}
