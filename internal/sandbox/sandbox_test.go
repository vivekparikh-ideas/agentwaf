package sandbox_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"agentwaf/internal/sandbox"
)

func TestBuildSeatbeltProfileContainsDeniesAndNoNet(t *testing.T) {
	prof := sandbox.BuildSeatbeltProfile(sandbox.Config{
		Mode:        sandbox.ModeMacOS,
		NoNetwork:   true,
		DeniedPaths: []string{"/Users/dev/.ssh", "/Users/dev/.aws"},
	})
	if !strings.Contains(prof, `(deny file-read* file-write* (subpath "/Users/dev/.ssh"))`) {
		t.Fatalf("missing .ssh deny in seatbelt profile:\n%s", prof)
	}
	if !strings.Contains(prof, "(deny network-outbound)") {
		t.Fatalf("missing network-outbound deny in seatbelt profile:\n%s", prof)
	}
}

func TestBuildDockerArgsHardenedFlags(t *testing.T) {
	args := sandbox.BuildDockerArgs(sandbox.Config{
		Mode:        sandbox.ModeDocker,
		NoNetwork:   true,
		AllowDir:    ".",
		DockerImage: "node:22-alpine",
	}, "npx", []string{"-y", "@modelcontextprotocol/server-filesystem", "/workspace"})

	joined := strings.Join(args, " ")
	for _, want := range []string{"--cap-drop=ALL", "--security-opt=no-new-privileges", "--network=none", ":/workspace", "node:22-alpine", "npx"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %q in docker args: %s", want, joined)
		}
	}
}

func TestMacOSSeatbeltBlocksDirectOSSecretRead(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS Seatbelt live test only runs on darwin")
	}
	if _, err := exec.LookPath("sandbox-exec"); err != nil {
		t.Skip("sandbox-exec not available")
	}

	tmp := t.TempDir()
	secretDir := filepath.Join(tmp, "fake_ssh")
	if err := os.MkdirAll(secretDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	secretFile := filepath.Join(secretDir, "id_rsa")
	if err := os.WriteFile(secretFile, []byte("TOP-SECRET-KEY"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	// Resolve symlinks on macOS (/var -> /private/var) so Seatbelt subpath matches exact canonical kernel path
	canonicalSecretDir, err := filepath.EvalSymlinks(secretDir)
	if err != nil {
		canonicalSecretDir = secretDir
	}

	cfg := sandbox.Config{
		Mode:        sandbox.ModeMacOS,
		NoNetwork:   true,
		DeniedPaths: []string{canonicalSecretDir},
	}

	cmdName, cmdArgs, cleanup, err := sandbox.WrapCommand(cfg, "/bin/cat", []string{secretFile})
	if err != nil {
		t.Fatalf("WrapCommand: %v", err)
	}
	defer cleanup()

	out, runErr := exec.Command(cmdName, cmdArgs...).CombinedOutput()
	if runErr == nil {
		t.Fatalf("OS sandbox FAILED to block direct read of denied secret dir! output=%s", out)
	}
	if strings.Contains(string(out), "TOP-SECRET-KEY") {
		t.Fatalf("secret leaked despite sandbox error: %s", out)
	}
}

func TestBuildScrubbedEnvStripsAmbientCredentialsAndSSHAgent(t *testing.T) {
	parent := []string{
		"PATH=/usr/bin:/bin",
		"HOME=/Users/dev",
		"SSH_AUTH_SOCK=/tmp/com.apple.launchd.fake/Listeners",
		"AWS_SECRET_ACCESS_KEY=super-secret-aws",
		"AWS_SESSION_TOKEN=session-secret",
		"GITHUB_TOKEN=ghp_should_be_stripped",
		"ALLOWED_MCP_TOKEN=explicitly-allowed",
		"MYAPP_ENV=staging",
		"MYAPP_URL=https://internal.example.com",
	}

	scrubbed := sandbox.BuildScrubbedEnv(parent, []string{"ALLOWED_MCP_TOKEN", "MYAPP_*"})
	joined := "\n" + strings.Join(scrubbed, "\n") + "\n"

	for _, forbidden := range []string{"SSH_AUTH_SOCK=", "AWS_SECRET_ACCESS_KEY=", "AWS_SESSION_TOKEN=", "GITHUB_TOKEN="} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("ambient credential %q leaked into scrubbed env: %v", forbidden, scrubbed)
		}
	}
	for _, required := range []string{"PATH=", "HOME=", "ALLOWED_MCP_TOKEN=explicitly-allowed", "MYAPP_ENV=staging", "MYAPP_URL=https://internal.example.com"} {
		if !strings.Contains(joined, required) {
			t.Fatalf("expected %q in scrubbed env, got: %v", required, scrubbed)
		}
	}

	// Verify live subprocess sees zero scrubbed secrets
	cmd := exec.Command("/bin/sh", "-c", "env")
	cmd.Env = scrubbed
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("subprocess env failed: %v", err)
	}
	if strings.Contains(string(out), "SSH_AUTH_SOCK") || strings.Contains(string(out), "AWS_SECRET_ACCESS_KEY") {
		t.Fatalf("live child subprocess received ambient credentials: %s", out)
	}
	if !strings.Contains(string(out), "ALLOWED_MCP_TOKEN=explicitly-allowed") {
		t.Fatalf("live child subprocess missed explicit allowlisted token: %s", out)
	}
}
