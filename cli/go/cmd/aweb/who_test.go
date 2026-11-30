package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/standinghome"
)

// countingServer answers nothing useful and counts every request, so a test
// can prove a command made none.
func countingServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(server.Close)
	return server, &requests
}

func buildAweb(t *testing.T, ctx context.Context) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "aweb.exe")
	build := exec.CommandContext(ctx, "go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build aweb: %v\n%s", err, out)
	}
	return bin
}

type awebRun struct {
	stdout []byte
	stderr []byte
	exit   int
}

// runAweb runs the built binary with every selector and service locator
// pointed at server, so any request it makes is counted.
func runAweb(t *testing.T, ctx context.Context, bin, dir, serverURL string, env []string, args ...string) awebRun {
	t.Helper()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"HOME="+dir, "USERPROFILE="+dir, "XDG_CONFIG_HOME="+dir, "XDG_STATE_HOME="+dir, "APPDATA="+dir,
		"AWEB_URL="+serverURL, "AWID_REGISTRY_URL="+serverURL, "AW_NO_UPDATE_CHECK=",
	)
	cmd.Env = append(cmd.Env, env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	exit := 0
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		exit = exitErr.ExitCode()
	} else if err != nil {
		t.Fatalf("run aweb %v: %v", args, err)
	}
	return awebRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: exit}
}

func canonicalDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeFrozenHome(t *testing.T, root string) {
	t.Helper()
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"signing.key": "frozen key", "identity.yaml": "did: did:key:z6Mk\n"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// A crossed home, selected by any of the three standing selectors, is refused
// before any request, while the version probe stays offline and succeeds with
// the same home selected.
func TestWhoRefusesACrossedHomeWithoutNetwork(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	server, requests := countingServer(t)

	for _, selector := range []string{"flag", "environment", "default"} {
		t.Run(selector, func(t *testing.T) {
			dir := canonicalDir(t)
			frozen := filepath.Join(canonicalDir(t), "frozen")
			var args, env []string
			switch selector {
			case "flag":
				writeFrozenHome(t, frozen)
				args = []string{"--identity-home", frozen}
			case "environment":
				writeFrozenHome(t, frozen)
				env = []string{standinghome.EnvVar + "=" + frozen}
			case "default":
				writeFrozenHome(t, filepath.Join(dir, standinghome.DefaultDirName))
			}
			before := requests.Load()

			who := runAweb(t, ctx, bin, dir, server.URL, env, append(append([]string{}, args...), "who", "--json")...)
			if who.exit != 2 {
				t.Fatalf("who exit %d, want 2; stdout=%s stderr=%s", who.exit, who.stdout, who.stderr)
			}
			var envelope struct {
				Error struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal(who.stdout, &envelope); err != nil || envelope.Error.Code == "" || envelope.Error.Message == "" {
				t.Fatalf("want one error envelope, got %q (%v)", who.stdout, err)
			}

			version := runAweb(t, ctx, bin, dir, server.URL, env, append(append([]string{}, args...), "version", "--json")...)
			if version.exit != 0 || len(version.stderr) != 0 {
				t.Fatalf("version with a crossed home: exit %d stderr=%s", version.exit, version.stderr)
			}
			if got := requests.Load() - before; got != 0 {
				t.Fatalf("%d requests reached the server", got)
			}
		})
	}
}

// A local seat home with no installed chain answers offline, with exactly the
// keys the standing edition's who entry promises and exit 0.
func TestWhoAnswersALocalSeatWithoutAChainOffline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	server, requests := countingServer(t)

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	didKey := awid.ComputeDIDKey(pub)
	home := filepath.Join(canonicalDir(t), "seat")
	if err := standinghome.WriteMarker(home); err != nil {
		t.Fatal(err)
	}
	if err := standinghome.SaveIdentity(home, standinghome.Identity{DIDKey: didKey}); err != nil {
		t.Fatal(err)
	}

	who := runAweb(t, ctx, bin, canonicalDir(t), server.URL, nil, "--identity-home", home, "who", "--json")
	if who.exit != 0 {
		t.Fatalf("who exit %d; stdout=%s stderr=%s", who.exit, who.stdout, who.stderr)
	}
	var answer map[string]any
	if err := json.Unmarshal(who.stdout, &answer); err != nil {
		t.Fatalf("who stdout %q: %v", who.stdout, err)
	}
	keys := []string{}
	for key := range answer {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	want := []string{"domain", "human_id", "id", "identity_valid", "kind", "outcome", "reason"}
	if len(keys) != len(want) {
		t.Fatalf("keys %v, want %v", keys, want)
	}
	for i := range want {
		if keys[i] != want[i] {
			t.Fatalf("keys %v, want %v", keys, want)
		}
	}
	if answer["id"] != didKey || answer["outcome"] != "unknown" || answer["identity_valid"] != nil {
		t.Fatalf("answer %v", answer)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("%d requests reached the server", got)
	}
}
