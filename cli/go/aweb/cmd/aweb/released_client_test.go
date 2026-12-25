package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/atomicfile"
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

// releasedArchive is the release archive of an aweb for this platform, as
// released: fetched once into the user's cache under its digest, and
// checked against that digest every time it is used, so what runs is the
// release and nothing a cache came to hold. A release that cannot be had
// fails the test.
func releasedArchive(t *testing.T, version string) []byte {
	t.Helper()
	platform := runtime.GOOS + "-" + runtime.GOARCH
	digest := releasedClients[version][platform]
	if digest == "" {
		t.Fatalf("aweb %s was not released for %s", version, platform)
	}
	released := func(archive []byte) bool {
		sum := sha256.Sum256(archive)
		return hex.EncodeToString(sum[:]) == digest
	}
	kept := filepath.Join(testhome.Cache, "aweb-released-clients", digest+".tar.gz")
	if archive, err := os.ReadFile(kept); err == nil && released(archive) {
		return archive
	}
	url := fmt.Sprintf("https://github.com/awebai/aweb/releases/download/aweb-v%s/aweb-%s-%s.tar.gz", version, version, platform)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	// In a process of its own: this one trusts its stack's certificate
	// authority in place of the system's, and can trust only one of them.
	fetch := exec.CommandContext(ctx, "curl", "--fail", "--silent", "--show-error", "--location", url)
	fetch.Env = []string{"HOME=" + t.TempDir(), "PATH=" + os.Getenv("PATH")}
	var said bytes.Buffer
	fetch.Stderr = &said
	archive, err := fetch.Output()
	if err != nil {
		t.Fatalf("the released aweb %s could not be fetched from %s: %v: %s", version, url, err, strings.TrimSpace(said.String()))
	}
	if !released(archive) {
		t.Fatalf("%s is not the released aweb %s: its SHA-256 is %x", url, version, sha256.Sum256(archive))
	}
	if err := os.MkdirAll(filepath.Dir(kept), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := atomicfile.Write(kept, archive, 0o600); err != nil {
		t.Fatal(err)
	}
	return archive
}

// releasedClientsHere unpacks the aweb of every released client, from its
// verified archive, into a directory of this test's own, by version.
func releasedClientsHere(t *testing.T) map[string]string {
	t.Helper()
	clients := map[string]string{}
	for version := range releasedClients {
		unpacked, err := gzip.NewReader(bytes.NewReader(releasedArchive(t, version)))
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
		client, err := os.OpenFile(filepath.Join(t.TempDir(), "aweb"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(client, files); err != nil {
			t.Fatal(err)
		}
		if err := client.Close(); err != nil {
			t.Fatal(err)
		}
		clients[version] = client.Name()
	}
	return clients
}

const (
	// notAHome is what a client says of a home it refuses for what it holds.
	notAHome = "is not a standing home"
	// homeOpened ends what a released client's `who` says once it has
	// opened a home of these tests and read whose it is: it then looks the
	// ID's domain up, and a test's domain has no record in the DNS.
	homeOpened = " has no _awid record\n"
	// domainLookedUp begins what it says there on a machine that reaches no
	// DNS: it opened the home, and its lookup failed.
	domainLookedUp = "lookup _awid."
)

// domainAsked is what a released client says once it has gone on to look
// domain up: that it has no record or, on a machine that reaches no DNS, that
// the lookup failed. Our full run has no network, and either answer shows that
// the client read what these tests are about.
func domainAsked(domain string) []string {
	return []string{domain + " has no _awid record", domainLookedUp + domain}
}

// saysOneOf is whether a client said one of these.
func saysOneOf(said []byte, these []string) bool {
	return slices.ContainsFunc(these, func(one string) bool { return strings.Contains(string(said), one) })
}

// releasedClientOpened runs the released client's `who` on the home in root
// and reports whether it opened it, with what it said. It opened the home
// only when it ran and went on to look up the domain of the ID the home
// holds: a client that did not start, or that stopped anywhere before that,
// did not.
func releasedClientOpened(t *testing.T, client, root string) (bool, string) {
	t.Helper()
	command := exec.Command(client, "who", "--identity-home", root)
	command.Env = []string{"HOME=" + t.TempDir(), "PATH=/usr/bin:/bin"}
	said, err := command.CombinedOutput()
	var ended *exec.ExitError
	ran := errors.As(err, &ended) && ended.ExitCode() == 2
	lookedUp := strings.HasSuffix(string(said), homeOpened) || strings.HasPrefix(string(said), domainLookedUp)
	return ran && lookedUp && !strings.Contains(string(said), notAHome), fmt.Sprintf("%v: %s", err, strings.TrimSpace(string(said)))
}

// releasedClientsOpen fails unless every released client opens the home in
// root.
func releasedClientsOpen(t *testing.T, clients map[string]string, what, root string) {
	t.Helper()
	for version, client := range clients {
		if opened, said := releasedClientOpened(t, client, root); !opened {
			names, _ := os.ReadDir(root)
			t.Fatalf("%s: aweb %s does not open %s, which holds %v: %s", what, version, root, names, said)
		}
	}
}

// releasedClientsOpenSeat fails unless every released client opens the home
// of the seat of the reviewer name that a start made in directory.
func releasedClientsOpenSeat(t *testing.T, directory, name string) {
	t.Helper()
	releasedClientsOpen(t, releasedClientsHere(t), "the seat "+name, filepath.Join(directory, "agents", "reviewer", "instances", name, ".aweb-standing-seat"))
}

// releasedClientsReadTheAcceptOf fails unless every released client reads the
// record of the accept of the seat of the reviewer name, that a start made in
// directory. It runs the fetch of the seat's certificate again, from the
// input the start kept of it, which reads that record and then asks the team's
// registry: a test's domain has no record in the DNS that a released client
// asks.
func releasedClientsReadTheAcceptOf(t *testing.T, directory, name string) {
	t.Helper()
	instance := filepath.Join(directory, "agents", "reviewer", "instances", name)
	// What the seat start names its certificate step's input
	// (aweb-messaging's lib/receipt.mjs, artifactRefs).
	kept := filepath.Join(instance, ".aweb-seat-binding-v1", "08-intent.json")
	var input struct {
		Call struct {
			Arguments struct {
				Team          string `json:"team"`
				Namespace     string `json:"namespace"`
				CertificateID string `json:"certificate_id"`
			} `json:"arguments"`
		} `json:"call"`
	}
	raw, err := os.ReadFile(kept)
	if err != nil || json.Unmarshal(raw, &input) != nil {
		t.Fatalf("the seat %s's fetch: %v %s", name, err, raw)
	}
	fetch := input.Call.Arguments
	for version, client := range releasedClientsHere(t) {
		command := exec.Command(client, "--identity-home", filepath.Join(instance, ".aweb-standing-seat"), "id", "team", "fetch-cert",
			"--team", fetch.Team, "--namespace", fetch.Namespace, "--cert-id", fetch.CertificateID, "--expected-binding-file", kept, "--json")
		command.Env = []string{"HOME=" + t.TempDir(), "PATH=/usr/bin:/bin"}
		if said, err := command.CombinedOutput(); err == nil || !saysOneOf(said, domainAsked(fetch.Namespace)) {
			t.Fatalf("aweb %s did not read the record of the seat %s's accept (%v): %s", version, name, err, said)
		}
	}
}

// TestAReleasedClientOpensTheMachinesHome: the machine's home, as this
// client leaves it after the machine is added and told its act service,
// after a start, a failed start, a stop and a harness's sign-in, is a home
// every released client opens. A released client refuses a home that holds a
// name it does not know, which this test shows first.
func TestAReleasedClientOpensTheMachinesHome(t *testing.T) {
	w := newLoginWorld(t)
	root, clients := w.machine.Root, releasedClientsHere(t)
	opened := func(after string) {
		t.Helper()
		releasedClientsOpen(t, clients, after, root)
	}
	opened("once added")

	// The check can fail, two ways. A name no released client knows at the
	// home's top level is refused; one under grants, a directory it admits
	// and opens files of by name only, is not. And a client that does not
	// run has opened nothing.
	for name, admitted := range map[string]bool{"a-later-clients.json": false, "grants/a-later-clients.json": true} {
		unknown := filepath.Join(root, name)
		made := ""
		if _, err := os.Stat(filepath.Dir(unknown)); os.IsNotExist(err) {
			made = filepath.Dir(unknown)
			if err := os.Mkdir(made, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		writeFileMode(t, unknown, "{}\n", 0o600)
		for version, client := range clients {
			if opened, said := releasedClientOpened(t, client, root); opened != admitted {
				t.Errorf("with %s in the home, aweb %s opened it: %v, want %v: %s", name, version, opened, admitted, said)
			}
		}
		if err := os.Remove(unknown); err != nil {
			t.Fatal(err)
		}
		if made != "" {
			if err := os.Remove(made); err != nil {
				t.Fatal(err)
			}
		}
	}
	notAClient := filepath.Join(t.TempDir(), "aweb")
	writeFileMode(t, notAClient, "not a client\n", 0o600)
	if opened, said := releasedClientOpened(t, notAClient, root); opened {
		t.Fatalf("a client that cannot run opened the home: %s", said)
	}
	if t.Failed() {
		return
	}
	opened("with nothing unknown left in it")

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
