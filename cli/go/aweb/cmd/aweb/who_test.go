package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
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

// sharedBinary is the aweb this test process built, once, for every test.
var (
	sharedBinaryOnce      sync.Once
	sharedBinaryDirectory string
	sharedBinaryError     error
)

func buildAweb(t *testing.T, _ context.Context) string {
	t.Helper()
	sharedBinaryOnce.Do(func() {
		if sharedBinaryDirectory, sharedBinaryError = os.MkdirTemp("", "aweb-bin-"); sharedBinaryError != nil {
			return
		}
		build := exec.Command("go", "build", "-o", filepath.Join(sharedBinaryDirectory, "aweb.exe"), ".")
		build.Dir, build.Env = processDirectory, processEnviron
		if out, err := build.CombinedOutput(); err != nil {
			sharedBinaryError = fmt.Errorf("build aweb: %w\n%s", err, out)
		}
	})
	if sharedBinaryError != nil {
		t.Fatal(sharedBinaryError)
	}
	return filepath.Join(sharedBinaryDirectory, "aweb.exe")
}

func removeSharedBinary() error {
	if sharedBinaryDirectory == "" {
		return nil
	}
	return os.RemoveAll(sharedBinaryDirectory)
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
	return runAwebWithInput(t, ctx, bin, dir, serverURL, env, "", args...)
}

// runAwebWithInput is runAweb with input on standard input.
func runAwebWithInput(t *testing.T, ctx context.Context, bin, dir, serverURL string, env []string, input string, args ...string) awebRun {
	t.Helper()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = strings.NewReader(input)
	cmd.Dir = dir
	cmd.Env = append(callerEnvironment(),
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

// callerEnvironment is this process's environment without the identity
// selectors, so each test sets exactly the ones it means.
func callerEnvironment() []string {
	var env []string
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if name == "AWEB_IDENTITY_HOME" || name == standinghome.EnvVar {
			continue
		}
		env = append(env, entry)
	}
	return env
}

func canonicalDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// writeIdentity writes aw's identity.yaml into a standing home.
func writeIdentity(t *testing.T, root string, identity awconfig.WorktreeIdentity) {
	t.Helper()
	if identity.Custody == "" {
		identity.Custody = awid.CustodySelf
	}
	if identity.IdentityScope == "" {
		identity.IdentityScope = awid.IdentityModeLocal
		if identity.StableID != "" {
			identity.IdentityScope = awid.IdentityModeGlobal
		}
	}
	if identity.CreatedAt == "" {
		identity.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if err := awconfig.SaveWorktreeIdentityTo(filepath.Join(root, "identity.yaml"), &identity); err != nil {
		t.Fatal(err)
	}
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
	writeIdentity(t, home, awconfig.WorktreeIdentity{DID: didKey})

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

// With no standing selector, an inherited AWEB_IDENTITY_HOME or a present
// ./.aw refuses the default home and is named, before any request, while
// version still answers.
func TestWhoRefusesTheDefaultBesideAFrozenSelector(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	server, requests := countingServer(t)

	for _, tc := range []struct {
		name, selector string
		dotAW          bool
	}{
		{"inherited AWEB_IDENTITY_HOME", "AWEB_IDENTITY_HOME", false},
		{"present ./.aw", "./.aw", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := canonicalDir(t)
			pub, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			standing := filepath.Join(dir, standinghome.DefaultDirName)
			if err := standinghome.WriteMarker(standing); err != nil {
				t.Fatal(err)
			}
			writeIdentity(t, standing, awconfig.WorktreeIdentity{DID: awid.ComputeDIDKey(pub)})
			var env []string
			if tc.dotAW {
				writeFrozenHome(t, filepath.Join(dir, ".aw"))
			} else {
				frozen := filepath.Join(canonicalDir(t), "frozen")
				writeFrozenHome(t, frozen)
				env = []string{"AWEB_IDENTITY_HOME=" + frozen}
			}
			before := requests.Load()
			who := runAweb(t, ctx, bin, dir, server.URL, env, "who", "--json")
			if who.exit != 2 || !bytes.Contains(who.stdout, []byte(tc.selector)) {
				t.Fatalf("who exit %d stdout %s: want exit 2 naming %s", who.exit, who.stdout, tc.selector)
			}
			version := runAweb(t, ctx, bin, dir, server.URL, env, "version", "--json")
			if version.exit != 0 {
				t.Fatalf("version exit %d", version.exit)
			}
			if got := requests.Load() - before; got != 0 {
				t.Fatalf("%d requests reached the server", got)
			}
		})
	}
}

// who, for the person signed in here, shows the addresses their registry
// binds to their ID, read at their recorded registry: none before an
// organisation gives them one, then each one it gives. The address they
// signed in with is not one of them.
func TestWhoShowsTheSignedInPersonsRegistryAddresses(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	if err := personlocal.Select(personlocal.Selection{Version: 1, Kind: "hosted", ID: w.Person.StableID, Domain: w.Domain,
		Home: filepath.Join(canonicalDir(t), "sign-in"), Origin: "https://app.example.test", Address: "pat@example.test", Registry: w.Person.RegistryURL}); err != nil {
		t.Fatal(err)
	}
	noHomeSelected(t)
	t.Chdir(canonicalDir(t))
	who := func(args ...string) (string, whoPerson) {
		t.Helper()
		var text, said bytes.Buffer
		if exit := runCLI(append([]string{"who"}, args...), &text, &said); exit != 0 {
			t.Fatalf("who %v: exit %d: %s %s", args, exit, text.String(), said.String())
		}
		var answer whoPerson
		if len(args) > 0 && json.Unmarshal(text.Bytes(), &answer) != nil {
			t.Fatalf("who %v answered %s", args, text.String())
		}
		return text.String(), answer
	}
	if text, _ := who(); !strings.HasPrefix(text, "You have no address yet.\nYour ID is "+w.Person.StableID+", at "+w.Domain+".") || strings.Contains(text, "pat@example.test") {
		t.Fatalf("who before an address: %q", text)
	}
	if _, answer := who("--json"); answer.ID != w.Person.StableID || len(answer.Addresses) != 0 {
		t.Fatalf("who before an address, to a program: %+v", answer)
	}

	registry, err := registrysel.Client(w.Resolver, w.Person.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RegisterAddressAt(ctx, w.Person.RegistryURL, w.Domain, "pat", w.Person.StableID, w.Person.DIDKey, w.NamespaceKey); err != nil {
		t.Fatalf("register the person's address: %v", err)
	}
	address := w.Domain + "/pat"
	if text, _ := who(); !strings.HasPrefix(text, "Your address is "+address+".\n") {
		t.Fatalf("who after the address: %q", text)
	}
	if _, answer := who("--json"); len(answer.Addresses) != 1 || answer.Addresses[0] != address {
		t.Fatalf("who after the address, to a program: %+v", answer)
	}
}
