package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/standingwake"
	"github.com/awebai/aw/aweb/internal/wake"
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
	// A file no standing home holds appears in the first seat: it is mixed,
	// never standing.
	if err := os.WriteFile(filepath.Join(brokenSeat, "grant.yaml"), []byte("team_id: aweb:awebai.org\n"), 0o600); err != nil {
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
			if err := os.Remove(filepath.Join(seat, "identity.yaml")); err != nil {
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
			listener := w.listenControl()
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

// writeRawRegistration stores a registration file exactly as given, the way
// another writer could leave it, without the released normalization.
func (w *wakeWorld) writeRawRegistration(home, doc string) {
	w.t.Helper()
	if err := os.MkdirAll(home, 0o700); err != nil {
		w.t.Fatal(err)
	}
	if err := standingwake.Initialize(w.defaultStore()); err != nil {
		w.t.Fatal(err)
	}
	if _, err := wake.NewStore(w.defaultStore()); err != nil {
		w.t.Fatal(err)
	}
	path := filepath.Join(w.defaultStore(), "registry.d", wake.HomeKey(home)+".json")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		w.t.Fatal(err)
	}
}

// A stored field whose original value is padded, or names a standing home
// through a link, is judged as stored: the released normalization would trim
// or resolve it into an accepted home, so the standing checks run first.
func TestWakeStatusJudgesAStoredFieldBeforeItIsNormalized(t *testing.T) {
	for name, field := range map[string]func(w *wakeWorld) string{
		"padded": func(w *wakeWorld) string { return w.verifiedHome("seat") + " " },
		"linked": func(w *wakeWorld) string {
			link := filepath.Join(filepath.Dir(w.home), "seat-link")
			if err := os.Symlink(w.verifiedHome("seat"), link); err != nil {
				w.t.Fatal(err)
			}
			return link
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWakeWorld(t)
			value := field(w)
			w.writeRawRegistration(w.instance, `{"home":"`+w.instance+`","identity_home":"`+value+`","delivery":"session","registered_at":"2026-11-30T00:00:00Z"}`)
			var one homeStatusAnswer
			decodeOK(t, w.run("", "wake", "status", "--home", w.instance, "--json"), &one)
			if one.Readiness.Code != "registration_mismatch" || !strings.Contains(one.Readiness.Detail, "identity_home") {
				t.Fatalf("a %s stored field was accepted: %+v", name, one.Readiness)
			}
		})
	}
}

// serveStatus answers every control request on the store's socket with the
// status built at answer time, as the broker builds it during the call.
func (w *wakeWorld) serveStatus(build func() wake.Status) {
	w.t.Helper()
	listener := w.listenControl()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 4096)
			_, _ = conn.Read(buf)
			status := build()
			data, _ := json.Marshal(wake.ControlResponse{OK: true, Status: &status})
			_, _ = conn.Write(append(data, '\n'))
			conn.Close()
		}
	}()
}

// healthyRow is the live row of a saved registration whose receiver is
// accepted, running and connected.
func healthyRow(t *testing.T, store string, home string, now time.Time) wake.InstanceStatus {
	t.Helper()
	s, err := wake.NewStore(store)
	if err != nil {
		t.Fatal(err)
	}
	reg, ok, err := s.LoadRegistration(home)
	if err != nil || !ok {
		t.Fatalf("load registration: ok=%v err=%v", ok, err)
	}
	row := wake.InstanceStatus{Home: reg.Home, IdentityHome: reg.IdentityHome, Delivery: reg.Delivery, RuntimeDelivery: reg.RuntimeDelivery, PrimaryIdentityHome: reg.PrimaryIdentityHome,
		Phase: wake.PhaseActive, LastInspectAt: now, StreamAdmitted: true, ChannelCore: wake.ChannelCoreStatus{Running: true, ReadinessState: "unknown", ReadinessWaiting: "inspect_done"}}
	for _, binding := range reg.ReceiveBindings() {
		row.ReceiveIdentities = append(row.ReceiveIdentities, wake.ReceiveIdentityStatus{IdentityHome: binding.IdentityHome, TeamID: binding.TeamID, Label: binding.Label, Controls: binding.Controls,
			DeliveryOwner: binding.DeliveryOwner, EventClasses: binding.EventClasses, StreamAdmitted: true, StreamPhase: string(wake.StreamLive)})
	}
	return row
}

// A live, healthy snapshot is ready: the broker stamps it during the call, so
// readiness takes its clock after the answer. A snapshot stamped in the
// future is still refused.
func TestWakeStatusJudgesALiveSnapshotAfterItArrives(t *testing.T) {
	for name, skew := range map[string]time.Duration{"fresh": 0, "future-stamped": time.Hour} {
		t.Run(name, func(t *testing.T) {
			w := newWakeWorld(t)
			w.seedRegistrationFor(w.instance, w.verifiedHome("seat"))
			w.serveStatus(func() wake.Status {
				now := time.Now().UTC().Add(skew)
				return wake.Status{UpdatedAt: now, StateDir: w.defaultStore(), DaemonRunning: true, DaemonPID: 1, DaemonVersion: "1.36.59",
					Streams: []wake.StreamStatus{}, Instances: []wake.InstanceStatus{healthyRow(t, w.defaultStore(), w.instance, now)}}
			})
			var one homeStatusAnswer
			decodeOK(t, w.run("", "wake", "status", "--home", w.instance, "--json"), &one)
			want := "ready"
			if skew > 0 {
				want = "observation_invalid"
			}
			if one.Readiness.Code != want {
				t.Fatalf("live %s snapshot: %+v, want %s", name, one.Readiness, want)
			}
		})
	}
}

// A rejected registration carries no delivery evidence in a live snapshot:
// no accepted receiver and no admitted stream, on the instance or its
// receive rows. Its valid neighbour keeps its own.
func TestWakeStatusClearsTheDeliveryEvidenceOfARejectedRow(t *testing.T) {
	w := newWakeWorld(t)
	w.seedRegistrationFor(w.instance, w.verifiedHome("seat"))
	rejected := filepath.Join(filepath.Dir(w.home), "rejected-instance")
	w.writeRawRegistration(rejected, `{"home":"`+rejected+`","identity_home":"`+w.verifiedHome("rejected-seat")+` ","delivery":"session","registered_at":"2026-11-30T00:00:00Z"}`)
	w.serveStatus(func() wake.Status {
		now := time.Now().UTC()
		good := healthyRow(t, w.defaultStore(), w.instance, now)
		good.ManagedReceiver = &wake.ManagedReceiver{OwnerID: "owner", Generation: 1}
		bad := wake.InstanceStatus{Home: rejected, Phase: wake.PhaseActive, StreamAdmitted: true, ManagedReceiver: &wake.ManagedReceiver{OwnerID: "owner", Generation: 2},
			ReceiveIdentities: []wake.ReceiveIdentityStatus{{IdentityHome: "/somewhere", StreamAdmitted: true, StreamPhase: string(wake.StreamLive)}}}
		return wake.Status{UpdatedAt: now, DaemonRunning: true, DaemonVersion: "1.36.59", Streams: []wake.StreamStatus{}, Instances: []wake.InstanceStatus{good, bad}}
	})
	r := w.run("", "wake", "status", "--json")
	var answer struct {
		Instances []wake.InstanceStatus `json:"instances"`
	}
	decodeOK(t, r, &answer)
	for _, row := range answer.Instances {
		switch row.Home {
		case rejected:
			if row.ManagedReceiver != nil || row.StreamAdmitted || row.ReceiveIdentities[0].StreamAdmitted {
				t.Fatalf("the rejected row keeps delivery evidence: %+v", row)
			}
		case w.instance:
			if row.ManagedReceiver == nil || !row.StreamAdmitted || !row.ReceiveIdentities[0].StreamAdmitted {
				t.Fatalf("the valid neighbour lost its evidence: %+v", row)
			}
		}
	}
}

// listenControl listens on the store's control socket, private to the user
// as the broker makes it, so the client's socket checks accept it. Like the
// broker (internal/wake/control_path_unix.go:14-19), it first makes the
// socket's directory 0700: a shortened path lives in the per-user runtime
// directory, which nothing else may have created on this host.
func (w *wakeWorld) listenControl() net.Listener {
	w.t.Helper()
	path := wakeSocketPath(w.defaultStore())
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		w.t.Fatal(err)
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { listener.Close() })
	if err := os.Chmod(path, 0o600); err != nil {
		w.t.Fatal(err)
	}
	return listener
}

// The expected receiver is judged as given, before the released
// normalization trims or resolves it: a padded identity home is refused, not
// trimmed into a request.
func TestWakeGuardedDeregisterJudgesTheExpectedReceiverAsGiven(t *testing.T) {
	w := newWakeWorld(t)
	w.seedRegistration(w.verifiedHome("seat"))
	seat := w.verifiedHome("receiver-seat")
	doc := `{"registration":{"home":"` + w.instance + `","identity_home":"` + seat + ` ","delivery":"session","registered_at":"2026-11-30T00:00:00Z"},"generation":1,"owner_id":"owner-1"}`
	path := filepath.Join(filepath.Dir(w.home), "expected-padded.json")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, w.run("", "wake", "deregister", "--home", w.instance, "--require-managed-stop", "--expect-registration", path, "--json"), "E_WAKE_RECEIVER_MISMATCH")
	w.wantRegistrationKept()
}

// A team whose certificate is gone when the registration is loaded no longer
// holds: the registration is reported, not delivered.
func TestWakeStatusRejectsATeamWhoseCertificateIsGoneOnLoad(t *testing.T) {
	w := newWakeWorld(t)
	seat := w.verifiedHome("seat")
	w.memberOf(seat, "backend:acme.example", true)
	w.seedRegistrationFor(w.instance, seat)
	if err := os.RemoveAll(filepath.Join(seat, "team-certs")); err != nil {
		t.Fatal(err)
	}
	var one homeStatusAnswer
	decodeOK(t, w.run("", "wake", "status", "--home", w.instance, "--json"), &one)
	if one.Readiness.Code != "registration_mismatch" || !strings.HasPrefix(one.Readiness.Detail, "wake_binding_unverified: ") {
		t.Fatalf("a team whose certificate is gone: %+v", one.Readiness)
	}
}

// Offline register judges the saved neighbours with the standing loader: a
// rejected neighbour owns no binding, so a valid home can take one its padded
// spelling would have claimed after aw's trimming.
func TestWakeRegisterIgnoresARejectedNeighboursBinding(t *testing.T) {
	w := newWakeWorld(t)
	seat := w.verifiedHome("seat")
	neighbour := filepath.Join(filepath.Dir(w.home), "neighbour-instance")
	w.writeRawRegistration(neighbour, `{"home":"`+neighbour+`","identity_home":"`+seat+` ","delivery":"session","registered_at":"2026-11-30T00:00:00Z"}`)
	if r := w.run("", "wake", "register", "--home", w.instance, "--identity-home", seat, "--delivery", "session"); r.exit != 0 {
		t.Fatalf("register beside a rejected neighbour: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
	}
	// A valid neighbour that owns the binding still refuses a second owner.
	other := filepath.Join(filepath.Dir(w.home), "other-instance")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if r := w.run("", "wake", "register", "--home", other, "--identity-home", seat, "--delivery", "session"); r.exit == 0 {
		t.Fatalf("a second owner of an accepted binding was saved: stdout %q", r.stdout)
	}
}

// A rejected registration's stream is excluded by the binding its live row
// reports, whatever spelling its saved file holds; a stream an accepted
// neighbour owns is kept.
func TestWakeStatusExcludesARejectedRowsStreamByItsLiveBinding(t *testing.T) {
	w := newWakeWorld(t)
	shared := w.verifiedHome("shared-seat")
	w.seedRegistrationFor(w.instance, shared)
	rejectedSeat := w.verifiedHome("rejected-seat")
	rejected := filepath.Join(filepath.Dir(w.home), "rejected-instance")
	w.writeRawRegistration(rejected, `{"home":"`+rejected+`","identity_home":"`+rejectedSeat+` ","delivery":"session","registered_at":"2026-11-30T00:00:00Z"}`)
	w.serveStatus(func() wake.Status {
		now := time.Now().UTC()
		bad := wake.InstanceStatus{Home: rejected, Phase: wake.PhaseActive, StreamAdmitted: true,
			ReceiveIdentities: []wake.ReceiveIdentityStatus{{IdentityHome: rejectedSeat, StreamAdmitted: true, StreamPhase: string(wake.StreamLive)}}}
		return wake.Status{UpdatedAt: now, DaemonRunning: true, DaemonVersion: "1.36.59",
			Streams:   []wake.StreamStatus{{IdentityHome: rejectedSeat, Admitted: true}, {IdentityHome: shared, Admitted: true}},
			Instances: []wake.InstanceStatus{healthyRow(t, w.defaultStore(), w.instance, now), bad}}
	})
	var answer struct {
		Streams []wake.StreamStatus `json:"streams"`
	}
	decodeOK(t, w.run("", "wake", "status", "--json"), &answer)
	if len(answer.Streams) != 1 || answer.Streams[0].IdentityHome != shared {
		t.Fatalf("streams after rejection: %+v", answer.Streams)
	}
}

// A saved registration the released rules refuse, such as runtime controls
// beside a native primary, is a rejected registration, not only a fault.
func TestWakeStatusRejectsAStoredRegistrationTheReleasedRulesRefuse(t *testing.T) {
	w := newWakeWorld(t)
	primary, seat := w.verifiedHome("primary"), w.verifiedHome("seat")
	w.writeRawRegistration(w.instance, `{"home":"`+w.instance+`","delivery":"native-channel","runtime_delivery":"native-channel","primary_identity_home":"`+primary+`","receive_identities":[{"identity_home":"`+seat+`","controls":true}],"registered_at":"2026-11-30T00:00:00Z"}`)
	var one homeStatusAnswer
	decodeOK(t, w.run("", "wake", "status", "--home", w.instance, "--json"), &one)
	if one.Readiness.Code != "registration_mismatch" || !strings.HasPrefix(one.Readiness.Detail, "wake_binding_unverified: ") {
		t.Fatalf("a refused saved registration: %+v", one.Readiness)
	}
}
