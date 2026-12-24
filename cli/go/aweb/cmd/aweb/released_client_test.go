package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/testhome"
)

// releasedClients are the released clients that must still open every home
// this client writes, each by the SHA-256 of its release archive for a
// platform. A machine's service is updated before its agents are, so a home
// the new client wrote is opened by an older one. Each release adds its line
// when it is cut. A client older than 0.1.5 is not supported.
var releasedClients = map[string]map[string]string{
	"0.1.8": {
		"darwin-arm64": "861abc19ddac56393f7e889cb9b499f84c054acd7f59dcf4d03ad766e8116f92",
		"linux-amd64":  "d0da26181320832df0fecd0a5db53ae382668b449e79e796495ff88f6c7000e9",
		"linux-arm64":  "be06ed6b32553940b912354989301daeafbe76404b0f2987f882837a63d0a1be",
	},
}

// releasedClient is the aweb of a release, as released: its archive is
// fetched once into the user's cache, by its digest, and never built here.
// A release that cannot be had fails the test.
func releasedClient(t *testing.T, version string) string {
	t.Helper()
	platform := runtime.GOOS + "-" + runtime.GOARCH
	digest := releasedClients[version][platform]
	if digest == "" {
		t.Fatalf("aweb %s was not released for %s", version, platform)
	}
	dir := filepath.Join(testhome.Cache, "aweb-released-clients", digest)
	client := filepath.Join(dir, "aweb")
	if _, err := os.Stat(client); err == nil {
		return client
	}
	url := fmt.Sprintf("https://github.com/awebai/aweb/releases/download/aweb-v%s/aweb-%s-%s.tar.gz", version, version, platform)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("the released aweb %s could not be fetched from %s: %v", version, url, err)
	}
	defer response.Body.Close()
	archive, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("the released aweb %s could not be fetched from %s: %s, %v", version, url, response.Status, err)
	}
	if sum := sha256.Sum256(archive); hex.EncodeToString(sum[:]) != digest {
		t.Fatalf("%s is not the released aweb %s: its SHA-256 is %x", url, version, sum)
	}
	unpacked, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	files := tar.NewReader(unpacked)
	for {
		header, err := files.Next()
		if err != nil {
			t.Fatalf("the archive of aweb %s holds no aweb: %v", version, err)
		}
		if header.Name == "aweb" && header.Typeflag == tar.TypeReg {
			break
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	staged, err := os.CreateTemp(dir, "aweb.*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(staged.Name())
	if _, err := io.Copy(staged, files); err != nil {
		t.Fatal(err)
	}
	if err := staged.Chmod(0o755); err != nil {
		t.Fatal(err)
	}
	if err := staged.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(staged.Name(), client); err != nil {
		t.Fatal(err)
	}
	return client
}

// notAHome is what a client says of a home it refuses for what it holds.
const notAHome = "is not a standing home"

// releasedClientOpens runs each released client's `who` on the home in root
// and returns what the first that refuses the home said, or "".
func releasedClientOpens(t *testing.T, root string) string {
	t.Helper()
	for version := range releasedClients {
		command := exec.Command(releasedClient(t, version), "who", "--identity-home", root)
		command.Env = []string{"HOME=" + t.TempDir(), "PATH=/usr/bin:/bin"}
		// Whatever else an old client says of a home it cannot use from
		// here, it has opened it.
		said, _ := command.CombinedOutput()
		if strings.Contains(string(said), notAHome) {
			return "aweb " + version + ": " + strings.TrimSpace(string(said))
		}
	}
	return ""
}

// releasedClientsOpenSeat fails unless every released client opens the home
// of the seat of the reviewer name that a start made in directory.
func releasedClientsOpenSeat(t *testing.T, directory, name string) {
	t.Helper()
	seat := filepath.Join(directory, "agents", "reviewer", "instances", name, ".aweb-standing-seat")
	if refused := releasedClientOpens(t, seat); refused != "" {
		names, _ := os.ReadDir(seat)
		t.Fatalf("a released client refuses the home of the seat %s, which holds %v: %s", name, names, refused)
	}
}

// TestAReleasedClientOpensTheMachinesHome: the machine's home, as this
// client leaves it after the machine is added and told its act service,
// after a start, a failed start, a stop and a harness's sign-in, is a home
// every released client opens. A released client refuses a home that holds a
// name it does not know, which this test shows first.
func TestAReleasedClientOpensTheMachinesHome(t *testing.T) {
	w := newLoginWorld(t)
	root := w.machine.Root
	opened := func(after string) {
		t.Helper()
		if refused := releasedClientOpens(t, root); refused != "" {
			names, _ := os.ReadDir(root)
			t.Fatalf("%s, a released client refuses the machine's home, which holds %v: %s", after, names, refused)
		}
	}
	// The check can fail: a name no released client knows is refused.
	unknown := filepath.Join(root, "a-later-clients.json")
	writeFileMode(t, unknown, "{}\n", 0o600)
	if refused := releasedClientOpens(t, root); !strings.Contains(refused, "it also holds a-later-clients.json") {
		t.Fatalf("a home with a name no released client knows was opened: %q", refused)
	}
	if err := os.Remove(unknown); err != nil {
		t.Fatal(err)
	}
	opened("once added")

	if _, err := writeActService(root, "https://app.example.org", w.acts.directory, false); err != nil {
		t.Fatal(err)
	}
	opened("told its act service")

	if answer := w.asks(w.ctx, w.signed(w.ownerKey, w.actWorld.start(nil))); answer.Outcome != awid.MachineActStarted {
		t.Fatalf("a start answered %+v", answer)
	}
	opened("after a start")

	w.refuses("spawn", "E_SPAWN_INCOMPLETE")
	if answer := w.asks(w.ctx, w.signed(w.ownerKey, w.actWorld.start(func(act map[string]any) { act["name"] = "dev-2" }))); answer.Outcome != awid.MachineActFailed {
		t.Fatalf("a start the framework failed answered %+v", answer)
	}
	opened("after a failed start")

	w.actWorld.status(w.here("dev-1", "developer", "codex", w.team(), true))
	if answer := w.asks(w.ctx, w.signed(w.ownerKey, w.actWorld.stop(nil))); answer.Outcome != awid.MachineActStopped {
		t.Fatalf("a stop answered %+v", answer)
	}
	opened("after a stop")

	if started, _ := w.start("standin", nil); started.State != awid.HarnessLoginRunning {
		t.Fatalf("a sign-in answered %+v", started)
	}
	opened("after a harness's sign-in began")
}
