package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
	"gopkg.in/yaml.v3"
)

func pinStoreYAML(t *testing.T, store *awid.PinStore) []byte {
	t.Helper()
	data, err := yaml.Marshal(store)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func pinStoreWithAddress(did, address string) *awid.PinStore {
	store := awid.NewPinStore()
	store.StorePin(did, address, "", "")
	return store
}

func TestCompareAndSetPinStoreAcceptsCurrentPrecondition(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known_agents.yaml")
	expected := awid.NewPinStore()
	desired := pinStoreWithAddress("did:key:zAlice", "acme.com/alice")

	if err := compareAndSetPinStore(path, pinStoreYAML(t, expected), pinStoreYAML(t, desired)); err != nil {
		t.Fatalf("matching precondition was refused: %v", err)
	}

	got, err := awid.LoadPinStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Addresses["acme.com/alice"] != "did:key:zAlice" {
		t.Fatalf("desired pin was not committed: %#v", got.Addresses)
	}
}

func TestCompareAndSetPinStoreFailsClosedWhenLockCannotBeCreated(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blocker, []byte("unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(blocker, "known_agents.yaml")
	err := compareAndSetPinStore(
		path,
		pinStoreYAML(t, awid.NewPinStore()),
		pinStoreYAML(t, pinStoreWithAddress("did:key:zAlice", "acme.com/alice")),
	)
	if err == nil || !strings.Contains(err.Error(), "lock trust pin store") {
		t.Fatalf("lock failure must visibly refuse the mutation, got %v", err)
	}
	content, readErr := os.ReadFile(blocker)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(content) != "unchanged" {
		t.Fatalf("lock failure damaged the existing path: %q", content)
	}
}

// The precondition is a snapshot taken before the lock, so it can be an empty
// store while the file on disk is corrupt. If the load error were swallowed and
// an unreadable store treated as empty, the precondition would match, and the
// commit would overwrite the damaged trust database instead of surfacing it —
// destroying the pins rather than refusing to proceed. Asserting the file is
// unchanged is what separates that from a refusal.
func TestCompareAndSetPinStoreRefusesToCommitOverACorruptStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known_agents.yaml")
	corrupt := "pins: 42\naddresses: {}\n"
	if err := os.WriteFile(path, []byte(corrupt), 0o600); err != nil {
		t.Fatal(err)
	}

	err := compareAndSetPinStore(
		path,
		pinStoreYAML(t, awid.NewPinStore()),
		pinStoreYAML(t, pinStoreWithAddress("did:key:zAlice", "acme.com/alice")),
	)
	if err == nil {
		t.Fatal("a corrupt store on disk was committed over, want a visible refusal")
	}
	if !strings.Contains(err.Error(), "corrupt") {
		t.Fatalf("error %q does not report the corrupt store: the mutation was refused by a different check", err)
	}

	content, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(content) != corrupt {
		t.Fatalf("the corrupt store was overwritten:\n%s", content)
	}
}

// Another process on the same home committed a pin for a different
// address after this writer read the store. The two changes commute, so both
// are kept: this writer's change is applied on top of the other's.
func TestCompareAndSetPinStoreKeepsAnotherWritersChangeToADifferentKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known_agents.yaml")
	expected := awid.NewPinStore()
	alice := pinStoreWithAddress("did:key:zAlice", "acme.com/alice")
	bob := pinStoreWithAddress("did:key:zBob", "acme.com/bob")

	if err := compareAndSetPinStore(path, pinStoreYAML(t, expected), pinStoreYAML(t, alice)); err != nil {
		t.Fatal(err)
	}
	if err := compareAndSetPinStore(path, pinStoreYAML(t, expected), pinStoreYAML(t, bob)); err != nil {
		t.Fatalf("a change to another key was refused: %v", err)
	}

	got, err := awid.LoadPinStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Addresses["acme.com/alice"] != "did:key:zAlice" || got.Addresses["acme.com/bob"] != "did:key:zBob" {
		t.Fatalf("both writers' pins should be kept: %#v", got.Addresses)
	}
}

// The control: another writer pinned the same address to a different key.
// That is a real conflict, so the stale writer is refused and the committed
// pin stands.
func TestCompareAndSetPinStoreRefusesAnotherWritersDifferentValueForTheSameKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known_agents.yaml")
	expected := awid.NewPinStore()
	first := pinStoreWithAddress("did:key:zAlice", "acme.com/alice")
	second := pinStoreWithAddress("did:key:zMallory", "acme.com/alice")

	if err := compareAndSetPinStore(path, pinStoreYAML(t, expected), pinStoreYAML(t, first)); err != nil {
		t.Fatal(err)
	}
	err := compareAndSetPinStore(path, pinStoreYAML(t, expected), pinStoreYAML(t, second))
	if err == nil || !strings.Contains(err.Error(), "changed since it was read") {
		t.Fatalf("a different key for the same address must be refused, got %v", err)
	}

	got, err := awid.LoadPinStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Addresses["acme.com/alice"] != "did:key:zAlice" || got.Pins["did:key:zMallory"] != nil {
		t.Fatalf("the stale writer changed the committed pin: %#v", got.Addresses)
	}
}

func TestPinStoreCompareAndSetRequestIsBounded(t *testing.T) {
	input := strings.NewReader(strings.Repeat(" ", int(maxPinStoreCASRequestBytes)+1))
	if _, err := decodePinStoreCASRequest(input); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized request must be refused, got %v", err)
	}
}

// The command reads both snapshots from stdin and commits to --path, as
// channel-core calls it (packages/channel-core/src/local_aw.ts:53).
func TestPinStoreCompareAndSetCommandReadsSnapshotsFromStdin(t *testing.T) {
	w := newWakeWorld(t)
	path := filepath.Join(filepath.Dir(w.home), "known_agents.yaml")
	expected := string(pinStoreYAML(t, awid.NewPinStore()))
	desired := string(pinStoreYAML(t, pinStoreWithAddress("did:key:zAlice", "acme.com/alice")))
	input := `{"expected_yaml":` + quotedJSON(expected) + `,"desired_yaml":` + quotedJSON(desired) + `}`
	if r := w.run(input, "id", "pin-store", "compare-and-set", "--path", path); r.exit != 0 || r.stdout != "" {
		t.Fatalf("compare-and-set: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
	}
	got, err := awid.LoadPinStore(path)
	if err != nil || got.Addresses["acme.com/alice"] != "did:key:zAlice" {
		t.Fatalf("the pin was not committed (%v): %#v", err, got)
	}
}

// Without --path the command commits to the standing client's own trust
// store, aw's known_agents.yaml at aweb's config location, never the frozen
// client's store under ~/.config/aw.
func TestPinStoreCompareAndSetDefaultsToTheStandingTrustStore(t *testing.T) {
	w := newWakeWorld(t)
	expected := string(pinStoreYAML(t, awid.NewPinStore()))
	desired := string(pinStoreYAML(t, pinStoreWithAddress("did:key:zAlice", "acme.com/alice")))
	input := `{"expected_yaml":` + quotedJSON(expected) + `,"desired_yaml":` + quotedJSON(desired) + `}`
	if r := w.run(input, "id", "pin-store", "compare-and-set"); r.exit != 0 {
		t.Fatalf("compare-and-set: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
	}
	got, err := awid.LoadPinStore(filepath.Join(w.home, ".config", "aweb-standing", "known_agents.yaml"))
	if err != nil || got.Addresses["acme.com/alice"] != "did:key:zAlice" {
		t.Fatalf("the standing trust store was not written (%v): %#v", err, got)
	}
	if _, err := os.Stat(filepath.Join(w.home, ".config", "aw")); !os.IsNotExist(err) {
		t.Fatalf("the frozen client's config was touched: %v", err)
	}
}

// A conflicting writer is refused with exit 1 and the reason on stdout, so
// channel-core sees the refusal (local_aw.ts:115-126).
func TestPinStoreCompareAndSetCommandRefusesAStaleConflictingWriter(t *testing.T) {
	w := newWakeWorld(t)
	path := filepath.Join(filepath.Dir(w.home), "known_agents.yaml")
	empty := string(pinStoreYAML(t, awid.NewPinStore()))
	first := `{"expected_yaml":` + quotedJSON(empty) + `,"desired_yaml":` + quotedJSON(string(pinStoreYAML(t, pinStoreWithAddress("did:key:zAlice", "acme.com/alice")))) + `}`
	second := `{"expected_yaml":` + quotedJSON(empty) + `,"desired_yaml":` + quotedJSON(string(pinStoreYAML(t, pinStoreWithAddress("did:key:zMallory", "acme.com/alice")))) + `}`
	if r := w.run(first, "id", "pin-store", "compare-and-set", "--path", path); r.exit != 0 {
		t.Fatalf("first writer: exit %d stderr %q", r.exit, r.stderr)
	}
	r := w.run(second, "id", "pin-store", "compare-and-set", "--path", path)
	if r.exit == 0 || !strings.Contains(r.stdout+r.stderr, "trust pin store changed since it was read; refusing stale mutation") {
		t.Fatalf("a stale conflicting writer: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
	}
}

func quotedJSON(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	value = strings.ReplaceAll(value, "\n", `\n`)
	return `"` + value + `"`
}
