package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/internal/standinghome"
	"github.com/awebai/aw/internal/standingwake"
	"github.com/awebai/aw/internal/wake"
)

type statusAnswer struct {
	DaemonRunning bool              `json:"daemon_running"`
	Instances     []json.RawMessage `json:"instances"`
	Readiness     []verdictAnswer   `json:"readiness"`
}

type homeStatusAnswer struct {
	DaemonRunning bool          `json:"daemon_running"`
	Readiness     verdictAnswer `json:"readiness"`
}

type verdictAnswer struct {
	Home   string `json:"home"`
	Ready  bool   `json:"ready"`
	Code   string `json:"code"`
	Reason string `json:"reason"`
	Detail string `json:"detail"`
}

func decodeOK(t *testing.T, r wakeResult, into any) {
	t.Helper()
	if r.exit != 0 {
		t.Fatalf("exit %d, want 0; stdout=%q stderr=%q", r.exit, r.stdout, r.stderr)
	}
	if err := json.Unmarshal([]byte(r.stdout), into); err != nil {
		t.Fatalf("stdout is not the status answer: %v: %q", err, r.stdout)
	}
}

// seedRegistrationFor stores a registration for home through the shared wake
// operations, with its own standing identity home.
func (w *wakeWorld) seedRegistrationFor(home, identityHome string) {
	w.t.Helper()
	if err := os.MkdirAll(home, 0o700); err != nil {
		w.t.Fatal(err)
	}
	if err := standingwake.Initialize(w.defaultStore()); err != nil {
		w.t.Fatal(err)
	}
	store, err := wake.NewStore(w.defaultStore())
	if err != nil {
		w.t.Fatal(err)
	}
	reg := wake.Registration{Home: home, IdentityHome: identityHome, Delivery: "session", RegisteredAt: time.Now().UTC()}
	if err := wake.RegisterInStore(store, reg); err != nil {
		w.t.Fatal(err)
	}
}

func TestWakeStatusOnAMissingStoreReportsNothingRegistered(t *testing.T) {
	w := newWakeWorld(t)
	var all statusAnswer
	decodeOK(t, w.run("", "wake", "status", "--json"), &all)
	if all.DaemonRunning || len(all.Readiness) != 0 || len(all.Instances) != 0 {
		t.Fatalf("a missing store reported %+v", all)
	}
	var one homeStatusAnswer
	decodeOK(t, w.run("", "wake", "status", "--home", w.instance, "--min-daemon-version", "1.36.13", "--json"), &one)
	if one.Readiness.Ready || one.Readiness.Code != "daemon_not_running" || one.Readiness.Home != w.instance {
		t.Fatalf("verdict %+v, want daemon_not_running for %s", one.Readiness, w.instance)
	}
	if !strings.Contains(one.Readiness.Reason, "aweb wake") || strings.Contains(one.Readiness.Reason, "aw wake") {
		t.Fatalf("the reason names the wrong client: %q", one.Readiness.Reason)
	}
	if r := w.run("", "wake", "status"); r.exit != 0 || !strings.Contains(r.stdout, "none registered") {
		t.Fatalf("plain status: exit %d stdout %q", r.exit, r.stdout)
	}
	w.wantNoStore()
}

func TestWakeStatusRefusesAnInvalidMinimumVersion(t *testing.T) {
	w := newWakeWorld(t)
	wantRefused(t, w.run("", "wake", "status", "--home", w.instance, "--min-daemon-version", "latest", "--json"), "error")
	wantRefused(t, w.run("", "wake", "status", "--home", "relative/instance", "--json"), "error")
	w.wantNoStore()
}

// A stored registration whose identity home no longer resolves as standing
// is reported, not streamed: registration_mismatch with the resolver's
// diagnosis in detail. Its neighbour is judged on its own evidence.
func TestWakeStatusReportsAStoredRegistrationThatStoppedResolving(t *testing.T) {
	w := newWakeWorld(t)
	broken := filepath.Join(filepath.Dir(w.home), "broken-instance")
	brokenSeat := w.verifiedHome("broken-seat")
	w.seedRegistrationFor(broken, brokenSeat)
	w.seedRegistrationFor(w.instance, w.verifiedHome("seat"))
	// aw credentials appear in the first seat: it is mixed, never standing.
	if err := os.WriteFile(filepath.Join(brokenSeat, "identity.yaml"), []byte("did: did:key:z6Mk\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var all statusAnswer
	decodeOK(t, w.run("", "wake", "status", "--json"), &all)
	verdicts := map[string]verdictAnswer{}
	for _, v := range all.Readiness {
		verdicts[v.Home] = v
	}
	got, ok := verdicts[broken]
	if !ok || got.Ready || got.Code != "registration_mismatch" || !strings.Contains(got.Detail, "identity_home_not_standing") || !strings.Contains(got.Detail, "identity_home") {
		t.Fatalf("rejected registration verdict %+v (present %v)", got, ok)
	}
	if neighbour := verdicts[w.instance]; neighbour.Code != "daemon_not_running" {
		t.Fatalf("the neighbour was judged by the rejected registration: %+v", neighbour)
	}

	var one homeStatusAnswer
	decodeOK(t, w.run("", "wake", "status", "--home", broken, "--json"), &one)
	if one.Readiness.Code != "registration_mismatch" || !strings.Contains(one.Readiness.Detail, "identity_home_not_standing") {
		t.Fatalf("--home verdict %+v", one.Readiness)
	}
	plain := w.run("", "wake", "status")
	if plain.exit != 0 || !strings.Contains(plain.stdout, broken+": registration_mismatch") || !strings.Contains(plain.stdout, "identity_home_not_standing") {
		t.Fatalf("plain status does not show the cause: exit %d stdout %q", plain.exit, plain.stdout)
	}
}

// A stored binding whose claim no longer holds on load is reported, not
// streamed: its identity record is gone, or it claims a team no verified
// membership backs. Both are registration_mismatch with wake_binding_unverified
// in detail.
func TestWakeStatusReportsAStoredBindingThatIsNoLongerVerified(t *testing.T) {
	for name, spoil := range map[string]func(t *testing.T, w *wakeWorld, home, seat string){
		"identity record removed": func(t *testing.T, w *wakeWorld, home, seat string) {
			w.seedRegistrationFor(home, seat)
			if err := os.Remove(filepath.Join(seat, standinghome.IdentityFile)); err != nil {
				t.Fatal(err)
			}
		},
		"team claim stored": func(t *testing.T, w *wakeWorld, home, seat string) {
			if err := os.MkdirAll(home, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := standingwake.Initialize(w.defaultStore()); err != nil {
				t.Fatal(err)
			}
			store, err := wake.NewStore(w.defaultStore())
			if err != nil {
				t.Fatal(err)
			}
			reg := wake.Registration{Home: home, IdentityHome: seat, RuntimeDelivery: "external-session", Delivery: "session", RegisteredAt: time.Now().UTC(),
				ReceiveIdentities: []wake.ReceiveIdentity{{IdentityHome: seat, TeamID: "aweb:awebai.org", Controls: true}}}
			if err := wake.RegisterInStore(store, reg); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWakeWorld(t)
			spoiled := filepath.Join(filepath.Dir(w.home), "spoiled-instance")
			spoil(t, w, spoiled, w.verifiedHome("spoiled-seat"))
			w.seedRegistrationFor(w.instance, w.verifiedHome("seat"))
			var all statusAnswer
			decodeOK(t, w.run("", "wake", "status", "--json"), &all)
			verdicts := map[string]verdictAnswer{}
			for _, v := range all.Readiness {
				verdicts[v.Home] = v
			}
			got := verdicts[spoiled]
			if got.Ready || got.Code != "registration_mismatch" || !strings.HasPrefix(got.Detail, "wake_binding_unverified: ") {
				t.Fatalf("spoiled binding verdict %+v", got)
			}
			if neighbour := verdicts[w.instance]; neighbour.Code != "daemon_not_running" {
				t.Fatalf("the neighbour was judged by the spoiled binding: %+v", neighbour)
			}
		})
	}
}

func TestWakeStatusRefusesAStoreThatIsNotStanding(t *testing.T) {
	w := newWakeWorld(t)
	if err := os.MkdirAll(w.defaultStore(), 0o700); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, w.run("", "wake", "status", "--json"), "wake_store_not_standing")
	wantRefused(t, w.run("", "wake", "status", "--state-dir", filepath.Join(w.home, ".config", "aw", "wake"), "--json"), "wake_store_not_standing")
}

// expectedReceiver writes a managed_receiver expectation for home.
func (w *wakeWorld) expectedReceiver(home string) string {
	w.t.Helper()
	receiver := wake.ManagedReceiver{
		Registration: wake.Registration{Home: home, IdentityHome: w.standingHome("receiver-seat"), Delivery: "session", RegisteredAt: time.Now().UTC()},
		Generation:   1,
		OwnerID:      "owner-1",
	}
	data, err := json.Marshal(receiver)
	if err != nil {
		w.t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(w.home), "expected.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		w.t.Fatal(err)
	}
	return path
}

func TestWakeGuardedDeregisterNeedsBothGuards(t *testing.T) {
	w := newWakeWorld(t)
	expected := w.expectedReceiver(w.instance)
	wantRefused(t, w.run("", "wake", "deregister", "--home", w.instance, "--require-managed-stop", "--json"), "error")
	wantRefused(t, w.run("", "wake", "deregister", "--home", w.instance, "--expect-registration", expected, "--json"), "error")
	w.wantNoStore()
}

func TestWakeGuardedDeregisterRefusesAnotherHome(t *testing.T) {
	w := newWakeWorld(t)
	w.seedRegistration(w.verifiedHome("seat"))
	other := filepath.Join(filepath.Dir(w.home), "other-instance")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatal(err)
	}
	expected := w.expectedReceiver(other)
	wantRefused(t, w.run("", "wake", "deregister", "--home", w.instance, "--require-managed-stop", "--expect-registration", expected, "--json"), "E_WAKE_RECEIVER_MISMATCH")
	w.wantRegistrationKept()
}

func TestWakeGuardedDeregisterOnAMissingStoreHasNoManagedWorker(t *testing.T) {
	w := newWakeWorld(t)
	expected := w.expectedReceiver(w.instance)
	wantRefused(t, w.run("", "wake", "deregister", "--home", w.instance, "--require-managed-stop", "--expect-registration", expected, "--json"), "E_WAKE_NO_MANAGED_WORKER")
	w.wantNoStore()
}

// With no broker answering, the stop is unconfirmed: unknown, and the
// ordinary deregister never runs in its place.
func TestWakeGuardedDeregisterWithoutABrokerIsUnknownAndKeepsTheRegistration(t *testing.T) {
	w := newWakeWorld(t)
	w.seedRegistration(w.verifiedHome("seat"))
	expected := w.expectedReceiver(w.instance)
	wantRefused(t, w.run("", "wake", "deregister", "--home", w.instance, "--require-managed-stop", "--expect-registration", expected, "--json"), "E_WAKE_STOP_UNKNOWN")
	w.wantRegistrationKept()
}

// A broker that takes the request and drops the connection, or answers with
// something that is not a receipt, gives no confirmation: unknown, never
// success, and the registration stays.
func TestWakeGuardedDeregisterTreatsALostOrMalformedAnswerAsUnknown(t *testing.T) {
	for name, answer := range map[string]string{"lost": "", "malformed": "not json\n"} {
		t.Run(name, func(t *testing.T) {
			w := newWakeWorld(t)
			w.seedRegistration(w.verifiedHome("seat"))
			listener, err := net.Listen("unix", wakeSocketPath(w.defaultStore()))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { listener.Close() })
			go func() {
				for {
					conn, err := listener.Accept()
					if err != nil {
						return
					}
					buf := make([]byte, 4096)
					_, _ = conn.Read(buf)
					_, _ = conn.Write([]byte(answer))
					conn.Close()
				}
			}()
			expected := w.expectedReceiver(w.instance)
			wantRefused(t, w.run("", "wake", "deregister", "--home", w.instance, "--require-managed-stop", "--expect-registration", expected, "--json"), "E_WAKE_STOP_UNKNOWN")
			w.wantRegistrationKept()
		})
	}
}

func (w *wakeWorld) wantRegistrationKept() {
	w.t.Helper()
	entries, err := os.ReadDir(filepath.Join(w.defaultStore(), "registry.d"))
	if err != nil || len(entries) != 1 {
		w.t.Fatalf("registry.d holds %d entries (%v), want the registration kept", len(entries), err)
	}
}
