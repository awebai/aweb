package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// unknownAppContract is the refusal of `aweb app contract --json`.
const unknownAppContract = `{"error":{"code":"error","message":"unknown command \"contract\" for \"aweb app\""}}` + "\n"

func TestDesktopAppContractWithProductionBinary(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	bin := filepath.Join(t.TempDir(), "aweb.exe")
	if out, err := exec.CommandContext(ctx, "go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build aweb: %v\n%s", err, out)
	}

	for _, tc := range []struct {
		name   string
		args   []string
		exit   int
		stdout string
		stderr string
	}{
		{
			name:   "revision 6",
			args:   []string{"--app-contract", "--json"},
			stdout: `{"app_contract_revision":6,"features":[]}` + "\n",
		},
		{
			// aweb app is the owner's and holder's app commands
			// (app_role_cmd.go), so the probe's words are an unknown
			// subcommand of it, refused as JSON on stdout.
			name:   "no positional fallback",
			args:   []string{"app", "contract", "--json"},
			exit:   2,
			stdout: unknownAppContract,
		},
		{
			name:   "unknown flag",
			args:   []string{"--unknown-desktop-probe", "--json"},
			exit:   2,
			stderr: "unknown flag: --unknown-desktop-probe\n",
		},
		{
			name:   "missing json flag",
			args:   []string{"--app-contract"},
			exit:   2,
			stderr: "unknown flag: --app-contract\n",
		},
		{
			name:   "extra arguments",
			args:   []string{"--app-contract", "--json", "app", "contract"},
			exit:   2,
			stdout: unknownAppContract,
		},
		{
			name:   "version metadata",
			args:   []string{"version", "--json"},
			stdout: `{"version":"","commit":"","commit_repo":"","built":""}` + "\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			cmd := exec.CommandContext(ctx, bin, tc.args...)
			cmd.Dir = home
			cmd.Env = []string{
				"HOME=" + home,
				"USERPROFILE=" + home,
				"XDG_CONFIG_HOME=" + home,
				"XDG_STATE_HOME=" + home,
				"APPDATA=" + home,
				"PATH=" + home,
				"AWEB_URL=" + server.URL,
				"AWID_REGISTRY_URL=" + server.URL,
			}
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			if cmd.ProcessState == nil {
				t.Fatalf("run %q: %v", tc.args, err)
			}
			exit := cmd.ProcessState.ExitCode()
			t.Logf("argv=%q exit=%d stdout=%q stderr=%q", tc.args, exit, stdout.String(), stderr.String())
			if exit != tc.exit || stdout.String() != tc.stdout || stderr.String() != tc.stderr {
				t.Fatalf("want exit=%d stdout=%q stderr=%q", tc.exit, tc.stdout, tc.stderr)
			}
			entries, err := os.ReadDir(home)
			if err != nil || len(entries) != 0 {
				t.Fatalf("probe wrote user state: %v, %v", entries, err)
			}
		})
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("probe and controls made %d HTTP requests, want 0", got)
	}
}
