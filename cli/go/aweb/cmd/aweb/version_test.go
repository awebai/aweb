package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

// Ported from the E6.2 built-binary version check at d51e0e526f. The
// framework must be able to probe the exact executable before selecting a home.
func TestVersionJSONWithProductionBinary(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	for _, tc := range []struct {
		name    string
		ldflags string
		want    map[string]any
	}{
		{
			name: "unstamped",
			want: map[string]any{"version": "", "commit": "", "commit_repo": "", "built": ""},
		},
		{
			name:    "stamped",
			ldflags: "-X main.version=0.1.0 -X main.commit=abc1234 -X main.commitRepo=github.com/awebai/aweb -X main.date=2026-11-29T00:00:00Z",
			want: map[string]any{
				"version": "0.1.0", "commit": "abc1234",
				"commit_repo": "github.com/awebai/aweb", "built": "2026-11-29T00:00:00Z",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := filepath.Join(t.TempDir(), "aweb.exe")
			build := exec.CommandContext(ctx, "go", "build", "-ldflags", tc.ldflags, "-o", bin, ".")
			if out, err := build.CombinedOutput(); err != nil {
				t.Fatalf("build aweb: %v\n%s", err, out)
			}

			for _, args := range [][]string{
				{"version", "--json"},
				{"--json", "version"},
				{"--identity-home", "relative/.aw", "version", "--json"},
			} {
				dir := t.TempDir()
				run := exec.CommandContext(ctx, bin, args...)
				run.Dir = dir
				run.Env = append(os.Environ(),
					"HOME="+dir,
					"USERPROFILE="+dir,
					"XDG_CONFIG_HOME="+dir,
					"XDG_STATE_HOME="+dir,
					"APPDATA="+dir,
					"AWEB_IDENTITY_HOME=relative/.aw",
					"AWEB_URL="+server.URL,
					"AWID_REGISTRY_URL="+server.URL,
					"AW_NO_UPDATE_CHECK=",
				)
				var stderr bytes.Buffer
				run.Stderr = &stderr
				out, err := run.Output()
				if err != nil || stderr.Len() != 0 {
					t.Fatalf("%v: exit=%v stdout=%q stderr=%q", args, err, out, stderr.Bytes())
				}
				// Preserve JSON null so it cannot pass as an empty string.
				var answer map[string]any
				if err := json.Unmarshal(out, &answer); err != nil {
					t.Fatalf("%v: expected one JSON object: %v\n%s", args, err, out)
				}
				// Contract §1 reserves integration_contract for a binary
				// that keeps every promise of v1.
				if !reflect.DeepEqual(answer, tc.want) {
					t.Fatalf("%v: answer=%v, want %v", args, answer, tc.want)
				}
				entries, err := os.ReadDir(dir)
				if err != nil || len(entries) != 0 {
					t.Fatalf("%v: probe wrote user state: %v, %v", args, entries, err)
				}
			}
		})
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("probe made %d HTTP requests, want 0", got)
	}
}
