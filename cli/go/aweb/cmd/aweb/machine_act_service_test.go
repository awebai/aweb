//go:build unix

package main

import (
	"cmp"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	mathrand "math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/wake"
)

// The record of a machine's act service is kept beside the machine's home,
// not in it: a released client refuses a home that holds a name it does not
// know. A record an earlier build left in the home is moved out by the first
// read or write.
func TestTheActServiceRecordIsKeptBesideTheMachinesHome(t *testing.T) {
	root, directory := canonicalDir(t), canonicalDir(t)
	writeFileMode(t, filepath.Join(directory, orgDefinitionFile), "organization: example.org\n", 0o644)
	inHome, beside := filepath.Join(root, standinghome.ActServiceFile), standinghome.BesidePath(root, standinghome.ActServiceFile)
	if filepath.Dir(filepath.Dir(beside)) != filepath.Dir(root) || strings.HasPrefix(beside, root+string(filepath.Separator)) {
		t.Fatalf("%s is not beside %s", beside, root)
	}
	written, err := writeActService(root, "https://example.org", directory, false)
	if err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatalf("the home holds %v after the record was written, %v", entries, err)
	}
	if info, err := os.Stat(beside); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the record beside the home: %v, %v", info, err)
	}
	if info, err := os.Stat(filepath.Dir(beside)); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("the directory beside the home: %v, %v", info, err)
	}
	// What an earlier build left in the home: read from there once, and
	// moved.
	if err := os.Rename(beside, inHome); err != nil {
		t.Fatal(err)
	}
	if record, err := readActService(root); err != nil || record == nil || *record != written {
		t.Fatalf("a record left in the home reads %+v, %v", record, err)
	}
	if _, err := os.Lstat(inHome); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the record is still in the home: %v", err)
	}
	if _, err := os.Stat(beside); err != nil {
		t.Fatalf("the record was not moved beside the home: %v", err)
	}
	// With one in each place, the one beside the home is the record.
	writeFileMode(t, inHome, `{"version":1,"service_url":"https://stale.example.org","directory":""}`, 0o600)
	if record, err := readActService(root); err != nil || record == nil || *record != written {
		t.Fatalf("with a stale record in the home: %+v, %v", record, err)
	}
	if _, err := os.Lstat(inHome); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the stale record is still in the home: %v", err)
	}
	// What is beside the home is the record only when it reads as one:
	// otherwise the home's record is kept where it is, and nothing is read.
	kept, err := os.ReadFile(beside)
	if err != nil {
		t.Fatal(err)
	}
	for what, put := range map[string]func(){
		"a directory":      func() { err = os.Mkdir(beside, 0o700) },
		"not a record":     func() { err = os.WriteFile(beside, []byte("{}\n"), 0o600) },
		"another's record": func() { err = os.WriteFile(beside, []byte(`{"version":2,"service_url":"https://example.org"}`), 0o600) },
	} {
		if err := os.RemoveAll(beside); err != nil {
			t.Fatal(err)
		}
		if put(); err != nil {
			t.Fatal(err)
		}
		writeFileMode(t, inHome, string(kept), 0o600)
		if record, err := readActService(root); err == nil {
			t.Fatalf("with %s beside the home, the record read %+v", what, record)
		}
		if left, err := os.ReadFile(inHome); err != nil || string(left) != string(kept) {
			t.Fatalf("with %s beside the home, the home's record is %q, %v", what, left, err)
		}
		if err := os.Remove(inHome); err != nil {
			t.Fatal(err)
		}
	}
}

// Removing the machine removes its act service record with its home: a
// machine added again asks nobody until it is told whom.
func TestRemovingTheMachineRemovesItsActServiceRecord(t *testing.T) {
	root := filepath.Join(canonicalDir(t), "machine")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := writeActService(root, "https://example.org", "", false); err != nil {
		t.Fatal(err)
	}
	if err := clearMachineHome(root, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if record, err := readActService(root); record != nil || err != nil {
		t.Fatalf("a removed machine still has the record %+v, %v", record, err)
	}
	if _, err := os.Lstat(filepath.Dir(standinghome.BesidePath(root, standinghome.ActServiceFile))); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("what was kept beside the home is still there: %v", err)
	}
}

// The record of the service a machine asks for its acts is written by one
// writer, which takes only an https origin (http for loopback, as a team's
// server), only an organisation's directory, and never replaces a record
// unless asked to by name.
func TestTheActServiceRecordIsWrittenOnceAndOnlyForHTTPS(t *testing.T) {
	root, directory := canonicalDir(t), canonicalDir(t)
	writeFileMode(t, filepath.Join(directory, orgDefinitionFile), "organization: example.org\n", 0o644)
	if record, err := readActService(root); record != nil || err != nil {
		t.Fatalf("a home with no record reads %+v, %v", record, err)
	}
	refused := func(url, dir string, replace bool, code string) {
		t.Helper()
		var not *refusal
		if _, err := writeActService(root, url, dir, replace); !errors.As(err, &not) || not.code != code {
			t.Fatalf("writing %s in %s: %v, want %s", url, dir, err, code)
		}
	}
	for _, url := range []string{"http://example.org", "https://example.org/api", "https://example.org/", "ftp://example.org", "example.org", "https://user@example.org", ""} {
		refused(url, directory, false, codeActServiceInvalid)
	}
	refused("https://example.org", canonicalDir(t), false, codeActServiceDirectory)
	if record, err := readActService(root); record != nil || err != nil {
		t.Fatalf("a refused write left %+v, %v", record, err)
	}

	written, err := writeActService(root, "https://example.org", filepath.Join(directory), false)
	if err != nil || written.ServiceURL != "https://example.org" || written.Directory != directory {
		t.Fatalf("write: %+v, %v", written, err)
	}
	if record, err := readActService(root); err != nil || record == nil || *record != written {
		t.Fatalf("read back %+v, %v", record, err)
	}
	// The same record again is no change, and another is not written over it.
	if again, err := writeActService(root, "https://example.org", directory, false); err != nil || again != written {
		t.Fatalf("the same record again: %+v, %v", again, err)
	}
	refused("https://other.example.org", directory, false, codeActServiceSet)
	if record, err := readActService(root); err != nil || *record != written {
		t.Fatalf("a refused replacement left %+v, %v", record, err)
	}
	replaced, err := writeActService(root, "https://other.example.org", directory, true)
	if err != nil || replaced.ServiceURL != "https://other.example.org" {
		t.Fatalf("replace by name: %+v, %v", replaced, err)
	}

	// A machine nobody has been at has a service and no directory yet: the
	// record holds the service alone, and the directory is set later with no
	// replacement. Writing the service alone again never takes a directory
	// away.
	fresh := canonicalDir(t)
	alone, err := writeActService(fresh, "https://example.org", "", false)
	if err != nil || alone.ServiceURL != "https://example.org" || alone.Directory != "" {
		t.Fatalf("a service alone: %+v, %v", alone, err)
	}
	if record, err := readActService(fresh); err != nil || record == nil || *record != alone {
		t.Fatalf("read back %+v, %v", record, err)
	}
	set, err := writeActService(fresh, "https://example.org", directory, false)
	if err != nil || set.Directory != directory {
		t.Fatalf("its directory, set later: %+v, %v", set, err)
	}
	if again, err := writeActService(fresh, "https://example.org", "", false); err != nil || again != set {
		t.Fatalf("the service alone again: %+v, %v", again, err)
	}
	other := canonicalDir(t)
	writeFileMode(t, filepath.Join(other, orgDefinitionFile), "organization: other.example\n", 0o644)
	if _, err := writeActService(fresh, "https://example.org", other, false); err == nil {
		t.Fatal("another directory was written over the first")
	}
}

// actRelay is a stand-in for the service that carries acts, which is not in
// this repository: it takes the machine's signed list statement and answers,
// checks both under the machine's key, and gives the acts it was told to.
type actRelay struct {
	t             *testing.T
	server        *httptest.Server
	machineKeyDID string

	mu sync.Mutex
	// What it gives: the acts, whether it confirms the answers it is given,
	// ask_again_in, and a status to fail with instead.
	acts    []signedMachineAct
	confirm bool
	again   int
	fail    int
	// never are request_ids whose answers it does not confirm: what it
	// could not handle now.
	never map[string]bool
	// What it was given.
	statements []awid.MachineActList
	answers    [][]awid.MachineActAnswer
}

func newActRelay(t *testing.T, machineKeyDID string) *actRelay {
	t.Helper()
	r := &actRelay{t: t, machineKeyDID: machineKeyDID, again: 7}
	r.server = httptest.NewServer(http.HandlerFunc(r.serve))
	t.Cleanup(r.server.Close)
	return r
}

func (r *actRelay) serve(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var body struct {
		Statement string         `json:"statement"`
		Signature string         `json:"signature"`
		Answers   []signedAnswer `json:"answers"`
	}
	sent, err := io.ReadAll(req.Body)
	if err != nil || req.Method != http.MethodPost || req.URL.Path != machineActsPath || json.Unmarshal(sent, &body) != nil {
		http.Error(w, `{"error":{"code":"bad_request"}}`, http.StatusBadRequest)
		return
	}
	// The contract's bound of one call, which a service refuses past.
	if len(sent) > awid.MachineActCallMaxBytes || len(body.Answers) > awid.MachineActCallMaxAnswers {
		r.t.Errorf("a call of %d bytes with %d answers is over the bound", len(sent), len(body.Answers))
		http.Error(w, `{"code":"too_large"}`, http.StatusRequestEntityTooLarge)
		return
	}
	list, err := awid.VerifyMachineActList(body.Statement, body.Signature, r.machineKeyDID)
	if err != nil {
		r.t.Errorf("the list statement is not the machine's: %v", err)
		http.Error(w, `{"error":{"code":"signature_invalid"}}`, http.StatusUnauthorized)
		return
	}
	r.statements = append(r.statements, *list)
	given, confirmed := []awid.MachineActAnswer{}, []string{}
	for _, signed := range body.Answers {
		answer, err := awid.VerifyMachineActAnswer(signed.Answer, signed.Signature, r.machineKeyDID)
		if err != nil {
			r.t.Errorf("an answer is not the machine's: %v", err)
			continue
		}
		given = append(given, *answer)
		if r.confirm && answer.RequestID != "" && !r.never[answer.RequestID] {
			confirmed = append(confirmed, answer.RequestID)
		}
	}
	r.answers = append(r.answers, given)
	if r.fail != 0 {
		http.Error(w, `{"error":{"code":"unavailable"}}`, r.fail)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"acts": append([]signedMachineAct{}, r.acts...), "confirmed": confirmed, "ask_again_in": r.again})
}

func (r *actRelay) set(change func(*actRelay)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	change(r)
}

// calls is how many times the machine asked, and last the answers it gave
// the last time.
func (r *actRelay) calls() (int, []awid.MachineActAnswer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.answers) == 0 {
		return 0, nil
	}
	return len(r.answers), r.answers[len(r.answers)-1]
}

// loop is the machine's ask loop as `aweb wake run` starts it, on w's
// machine and framework, with its reports kept.
func (w *actWorld) loop(home string) (*machineActLoop, *wake.MachineActsStatus) {
	state := &wake.MachineActsStatus{}
	return &machineActLoop{
		home: func() (string, error) { return home, nil }, seen: w.acts.seen, resolver: w.acts.resolver, framework: w.acts.framework,
		now: time.Now, logf: w.acts.logf, report: func(s wake.MachineActsStatus) { *state = s },
	}, state
}

// TestAMachineWithNoActServiceAsksNobody: a machine added before there was
// such a record, or by a person who holds their own key, runs no loop: it
// asks no service, its status says so with the one command that sets one, and
// the home is otherwise as it was.
func TestAMachineWithNoActServiceAsksNobody(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newActWorld(t, ctx)
	relay := newActRelay(t, w.machineKeyDID)
	before, err := os.ReadDir(w.machine.Root)
	if err != nil {
		t.Fatal(err)
	}

	loop, state := w.loop(w.machine.Root)
	if wait := loop.round(ctx); wait != machineActIdle {
		t.Fatalf("a machine with no service looks again after %s, want %s", wait, machineActIdle)
	}
	if n, _ := relay.calls(); n != 0 {
		t.Fatalf("a machine with no service asked one %d times", n)
	}
	if state.Service != "" || !strings.Contains(state.None, "aweb machine act-service URL") {
		t.Fatalf("its status is %+v", state)
	}
	if said := machineActsLines(state); said != "It takes no requests for this machine: "+state.None+".\n" {
		t.Fatalf("the status says %q", said)
	}
	after, err := os.ReadDir(w.machine.Root)
	if err != nil || len(after) != len(before) {
		t.Fatalf("the home had %d entries and has %d, %v", len(before), len(after), err)
	}
	if _, err := loadStandingIdentity(w.machine, w.person.Resolver); err != nil {
		t.Fatalf("the machine's identity no longer loads: %v", err)
	}
	if ran := w.runs(); ran != nil {
		t.Fatalf("ran %q", ran)
	}

	// A computer that is no added machine has nothing to ask for.
	loop, state = w.loop(canonicalDir(t))
	if wait := loop.round(ctx); wait != machineActIdle || !strings.Contains(state.None, "aweb machine add") {
		t.Fatalf("a computer that is no machine: %s, %+v", wait, state)
	}
	if said := machineActsLines(nil); !strings.Contains(said, "has reported nothing") {
		t.Fatalf("a service that never reported says %q", said)
	}
}

// TestAMachineAsksItsServiceForItsActs: the machine asks the service its
// record names with a statement under its own key, runs each act it is
// given once however often it is listed, gives the answer at once and again
// until the service confirms it, asks again when the service says, within
// bounds, and backs off when the service fails.
func TestAMachineAsksItsServiceForItsActs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newActWorld(t, ctx)
	relay := newActRelay(t, w.machineKeyDID)
	record, err := writeActService(w.machine.Root, relay.server.URL, w.acts.directory, false)
	if err != nil {
		t.Fatal(err)
	}
	loop, state := w.loop(w.machine.Root)

	// Nothing waits: the machine asks again when the service says.
	if wait := loop.round(ctx); wait != 7*time.Second {
		t.Fatalf("asks again after %s, want 7s", wait)
	}
	if state.Service != record.ServiceURL || state.Directory != w.acts.directory || state.None != "" || state.LastError != "" {
		t.Fatalf("its status is %+v", state)
	}
	if said := machineActsLines(state); said != "It takes this machine's owner's requests from "+record.ServiceURL+", for the organization in "+w.acts.directory+".\n" {
		t.Fatalf("the status says %q", said)
	}
	for again, want := range map[int]time.Duration{0: time.Second, -5: time.Second, 1: time.Second, 300: 5 * time.Minute, 86400: 5 * time.Minute} {
		relay.set(func(r *actRelay) { r.again = again })
		if wait := loop.round(ctx); wait != want {
			t.Fatalf("told to ask again in %d s, asks after %s, want %s", again, wait, want)
		}
	}
	relay.set(func(r *actRelay) { r.again = 7 })

	// An act waits. The machine runs it and gives its answer at once.
	act := w.start(nil)
	relay.set(func(r *actRelay) { r.acts = []signedMachineAct{w.signed(w.ownerKey, act)} })
	if wait := loop.round(ctx); wait != 0 {
		t.Fatalf("with an answer to give, asks again after %s", wait)
	}
	spawned := w.acts.directory + ": spawn developer --name dev-1 --harness codex --team crew --idempotency-key " + act["request_id"].(string) + " --owner-act HANDED --json"
	if ran := w.runs(); len(ran) != 1 || ran[0] != spawned {
		t.Fatalf("ran %q", ran)
	}
	// The service lists it again, and does not yet confirm: nothing runs
	// twice, and the answer is given each time.
	for i := 0; i < 2; i++ {
		if wait := loop.round(ctx); wait != 7*time.Second {
			t.Fatalf("asks again after %s", wait)
		}
		if _, given := relay.calls(); len(given) != 1 || given[0].RequestID != act["request_id"] || given[0].Outcome != awid.MachineActStarted {
			t.Fatalf("gave %+v", given)
		}
	}
	if ran := w.runs(); ran != nil {
		t.Fatalf("an act listed again ran %q", ran)
	}
	// A service that fails: the answer is kept, and the machine asks again
	// after a wait drawn between one second and a bound that starts at five
	// seconds and doubles with each failure, up to five minutes.
	relay.set(func(r *actRelay) { r.fail = http.StatusServiceUnavailable })
	drawn := mathrand.New(mathrand.NewPCG(5, 30))
	loop.draw = drawn.Float64
	var waits []time.Duration
	for i, bound := range []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second, 5 * time.Minute, 5 * time.Minute, 5 * time.Minute} {
		wait := loop.round(ctx)
		if wait < time.Second || wait > bound {
			t.Fatalf("after %d failures asks again after %s, outside one second to %s", i+1, wait, bound)
		}
		waits = append(waits, wait)
	}
	// Drawn, not the bound: no two of these waits are the same, and the
	// three under the last bound are not five minutes.
	slices.Sort(waits)
	if len(slices.Compact(slices.Clone(waits))) != len(waits) || waits[len(waits)-1] == 5*time.Minute {
		t.Fatalf("a failing service was asked again after %v", waits)
	}
	if state.LastError == "" || state.LastErrorAt.IsZero() {
		t.Fatalf("a failing service left the status %+v", state)
	}
	// It answers again, and confirms: the answer is given once more, then no
	// more, and the wait is the service's again.
	relay.set(func(r *actRelay) { r.fail, r.confirm, r.acts = 0, true, nil })
	if wait := loop.round(ctx); wait != 7*time.Second {
		t.Fatalf("after the service came back asks again after %s", wait)
	}
	if _, given := relay.calls(); len(given) != 1 || given[0].RequestID != act["request_id"] {
		t.Fatalf("gave %+v", given)
	}
	loop.round(ctx)
	if _, given := relay.calls(); len(given) != 0 {
		t.Fatalf("a confirmed answer was given again: %+v", given)
	}

	// An act the machine refuses before it knows it is its owner's is kept
	// nowhere, and its refusal is given at once all the same.
	_, forger, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	forged := w.start(nil)
	relay.set(func(r *actRelay) { r.acts, r.confirm = []signedMachineAct{w.signed(forger, forged)}, false })
	if wait := loop.round(ctx); wait != 0 {
		t.Fatalf("with a refusal to give, asks again after %s", wait)
	}
	relay.set(func(r *actRelay) { r.acts = nil })
	loop.round(ctx)
	if _, given := relay.calls(); len(given) != 1 || given[0].RequestID != forged["request_id"] || given[0].Code != awid.MachineActSignatureInvalid || w.runs() != nil {
		t.Fatalf("gave %+v", given)
	}
	loop.round(ctx)
	if _, given := relay.calls(); len(given) != 0 {
		t.Fatalf("a refusal that is not kept was given twice: %+v", given)
	}

	// Each statement names this machine and this service, and no two carry
	// the same value.
	relay.set(func(r *actRelay) {
		nonces := map[string]bool{}
		for _, s := range r.statements {
			if s.Machine != w.machineID || s.ServiceURL != relay.server.URL || nonces[s.Nonce] {
				t.Fatalf("statement %+v", s)
			}
			nonces[s.Nonce] = true
		}
	})
}

// The held-key add records the service of the person's sign-in as the
// machine's act service, for the organisation's directory it runs in, and
// never writes over a record that is there.
func TestRecordingTheSignInsServiceAsTheMachinesActService(t *testing.T) {
	root, directory := canonicalDir(t), canonicalDir(t)
	writeFileMode(t, filepath.Join(directory, orgDefinitionFile), "organization: example.org\n", 0o644)
	sub := filepath.Join(directory, "agents")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	// Outside an organisation's directory the service is recorded alone, and
	// the person is told the command that sets the directory.
	if out := recordSignInActService(root, "https://app.example.org", canonicalDir(t)); out.ActService != "https://app.example.org" || !strings.Contains(out.ActServiceNote, "aweb machine act-service https://app.example.org") {
		t.Fatalf("outside an organisation's directory: %+v", out)
	}
	if record, err := readActService(root); err != nil || record == nil || record.Directory != "" {
		t.Fatalf("recorded %+v, %v", record, err)
	}
	if out := recordSignInActService(root, "https://app.example.org", sub); out.ActService != "https://app.example.org" || out.ActServiceNote != "" {
		t.Fatalf("in an organisation's directory: %+v", out)
	}
	if record, err := readActService(root); err != nil || record.Directory != directory {
		t.Fatalf("recorded %+v, %v", record, err)
	}
	// Another sign-in's service is not written over the first.
	if out := recordSignInActService(root, "https://other.example.org", sub); out.ActService != "https://app.example.org" || !strings.Contains(out.ActServiceNote, "--replace") {
		t.Fatalf("with a record there: %+v", out)
	}
}

// A machine whose record names a service and no directory asks that service
// and answers. Its owner's first start makes the directory, which the record
// then names, and the status says the definition there is the machine's own.
func TestAMachineWithAServiceAndNoDirectoryAsksAndAnswers(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newActWorld(t, ctx)
	relay := newActRelay(t, w.machineKeyDID)
	if _, err := writeActService(w.machine.Root, relay.server.URL, "", false); err != nil {
		t.Fatal(err)
	}
	loop, state := w.loop(w.machine.Root)
	stop := w.stop(nil)
	relay.set(func(r *actRelay) { r.acts = []signedMachineAct{w.signed(w.ownerKey, stop)} })
	if wait := loop.round(ctx); wait != 0 {
		t.Fatalf("with an answer to give, asks again after %s", wait)
	}
	if state.Service != relay.server.URL || state.Directory != "" || state.None != "" {
		t.Fatalf("its status is %+v", state)
	}
	want := "It takes this machine's owner's requests from " + relay.server.URL + ". It has no organization's directory yet: it makes one in your home when you first start an agent on it. To use your own instead, in your organization's directory run: aweb machine act-service " + relay.server.URL + "\n"
	if said := machineActsLines(state); said != want {
		t.Fatalf("the status says %q", said)
	}

	start := w.start(nil)
	relay.set(func(r *actRelay) { r.acts = []signedMachineAct{w.signed(w.ownerKey, start)} })
	loop.round(ctx)
	loop.round(ctx)
	// Answers are given in no promised order: each is found by its act.
	_, given := relay.calls()
	by := map[string]awid.MachineActAnswer{}
	for _, answer := range given {
		by[answer.RequestID] = answer
	}
	if len(given) != 2 || by[stop["request_id"].(string)].Code != awid.MachineActNoOrganizationDirectory || by[start["request_id"].(string)].Outcome != awid.MachineActStarted {
		t.Fatalf("gave %+v", given)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	label, _, _ := strings.Cut(w.world.op.domain, ".")
	made := filepath.Join(home, label)
	if ran := w.runs(); len(ran) != 1 || !strings.HasPrefix(ran[0], made+": spawn developer ") {
		t.Fatalf("ran %q, want a spawn in %s", ran, made)
	}
	if record, err := readActService(w.machine.Root); err != nil || record == nil || record.Directory != made {
		t.Fatalf("the record is %+v, %v", record, err)
	}
	loop.round(ctx)
	if state.Directory != made || !state.OwnDefinition || !strings.Contains(machineActsLines(state), "one this machine made itself") {
		t.Fatalf("its status is %+v: %q", state, machineActsLines(state))
	}
}

// TestAMachineGivesItsAnswersWithinTheCallsBound: one call holds at most
// 1 MiB and 50 answers (docs/machine-act.md). A machine with more to give
// than that gives the oldest first and the rest in the calls after, at once
// while the service confirms what it is given and at the service's pace when
// it confirms nothing, and an answer the service does not confirm goes
// again without holding the others back.
func TestAMachineGivesItsAnswersWithinTheCallsBound(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newActWorld(t, ctx)
	relay := newActRelay(t, w.machineKeyDID)
	if _, err := writeActService(w.machine.Root, relay.server.URL, w.acts.directory, false); err != nil {
		t.Fatal(err)
	}
	loop, _ := w.loop(w.machine.Root)
	ordered := func(given []awid.MachineActAnswer) bool {
		return slices.IsSortedFunc(given, func(a, b awid.MachineActAnswer) int {
			return cmp.Or(strings.Compare(a.AnsweredAt, b.AnsweredAt), strings.Compare(a.RequestID, b.RequestID))
		})
	}
	round := func(what string, want time.Duration) []awid.MachineActAnswer {
		t.Helper()
		if wait := loop.round(ctx); wait != want {
			t.Fatalf("%s: asks again after %s, want %s", what, wait, want)
		}
		_, given := relay.calls()
		if !ordered(given) {
			t.Fatalf("%s: gave its answers out of order", what)
		}
		return given
	}
	ids := func(given []awid.MachineActAnswer) []string {
		out := []string{}
		for _, answer := range given {
			out = append(out, answer.RequestID)
		}
		return out
	}

	// Twenty-four describes of a machine with many agents: each answer is near
	// the most a sealed body holds, and together they are over 1 MiB.
	many := make([]map[string]any, 0, 400)
	for i := 0; i < 400; i++ {
		many = append(many, w.here(fmt.Sprintf("dev-%03d-%s", i, strings.Repeat("x", 40)), "developer", "codex", w.team(), true))
	}
	w.status(many...)
	describes := []signedMachineAct{}
	for i := 0; i < 24; i++ {
		page, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		describes = append(describes, w.signed(w.ownerKey, w.act("machine.describe", map[string]any{"reply_key": base64.RawStdEncoding.EncodeToString(page.PublicKey().Bytes())}, nil)))
	}
	relay.set(func(r *actRelay) { r.acts = describes })
	round("with twenty-four acts to answer", 0)
	relay.set(func(r *actRelay) { r.acts = nil })
	// The service confirms nothing: the machine gives what fits, oldest
	// first, and waits as the service says, though more is left.
	first := round("a call that confirmed nothing", 7*time.Second)
	total := 0
	for _, answer := range first {
		if answer.Outcome != awid.MachineActAnswered || answer.Sealed == "" {
			t.Fatalf("a describe answered %+v", answer)
		}
		total += len(answer.Sealed)
	}
	if len(first) == 0 || len(first) >= 24 || total < awid.MachineActCallMaxBytes*3/4 {
		t.Fatalf("one call gave %d of twenty-four answers, %d bytes sealed", len(first), total)
	}
	if again := round("the same call again", 7*time.Second); !slices.Equal(ids(again), ids(first)) {
		t.Fatalf("an unconfirmed call gave %v, then %v", ids(first), ids(again))
	}
	// It confirms: the rest follow at once, and then nothing is left.
	relay.set(func(r *actRelay) { r.confirm = true })
	given := map[string]bool{}
	for _, id := range ids(round("a call the service confirmed, with more left", 0)) {
		given[id] = true
	}
	rest := round("the call with the rest", 7*time.Second)
	for _, id := range ids(rest) {
		if given[id] {
			t.Fatalf("a confirmed answer was given again: %s", id)
		}
		given[id] = true
	}
	if len(given) != 24 || len(round("with nothing left", 7*time.Second)) != 0 {
		t.Fatalf("the service was given %d of twenty-four answers", len(given))
	}

	// Fifty-five small answers, one of which the service does not confirm:
	// fifty go, then the rest with the one again, and only it after.
	w.status()
	stops := []signedMachineAct{}
	for i := 0; i < 55; i++ {
		stops = append(stops, w.signed(w.ownerKey, w.stop(nil)))
	}
	relay.set(func(r *actRelay) { r.acts, r.confirm = stops, false })
	round("with fifty-five acts to answer", 0)
	relay.set(func(r *actRelay) { r.acts = nil })
	fifty := round("a call that confirmed nothing", 7*time.Second)
	if len(fifty) != awid.MachineActCallMaxAnswers {
		t.Fatalf("one call gave %d answers", len(fifty))
	}
	stuck := fifty[0].RequestID
	relay.set(func(r *actRelay) { r.confirm, r.never = true, map[string]bool{stuck: true} })
	if again := round("fifty, all but one confirmed", 0); !slices.Equal(ids(again), ids(fifty)) {
		t.Fatalf("gave %v, then %v", ids(fifty), ids(again))
	}
	if six := round("the rest, with the unconfirmed one", 7*time.Second); len(six) != 6 || six[0].RequestID != stuck {
		t.Fatalf("after fifty gave %v", ids(six))
	}
	if one := round("the unconfirmed one alone", 7*time.Second); len(one) != 1 || one[0].RequestID != stuck {
		t.Fatalf("with one unconfirmed gave %v", ids(one))
	}

	// An answer the machine does not keep is given in exactly one call,
	// confirmed or not: a refusal before the act is proved its owner's,
	// which has the act's request_id, and the answer to bytes that are no
	// act, which has none. Listed again, the act is answered again.
	_, forger, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	forged := w.signed(forger, w.start(nil))
	unread := signedMachineAct{Act: "not an act", Signature: forged.Signature}
	once := func(given []awid.MachineActAnswer) (refusals, unreadable int) {
		for _, answer := range given {
			switch {
			case answer.Code == awid.MachineActSignatureInvalid && answer.RequestID != "":
				refusals++
			case answer.Code == awid.MachineActMalformed && answer.RequestID == "":
				unreadable++
			case answer.RequestID != stuck:
				t.Fatalf("gave %+v", answer)
			}
		}
		return refusals, unreadable
	}
	// The service confirms nothing here, so neither is given again for
	// want of a confirmation.
	for listing := 0; listing < 2; listing++ {
		relay.set(func(r *actRelay) { r.acts, r.confirm = []signedMachineAct{forged, unread}, false })
		round("with two acts it refuses unproved", 0)
		relay.set(func(r *actRelay) { r.acts = nil })
		if refusals, unreadable := once(round("the call that gives the two refusals", 7*time.Second)); refusals != 1 || unreadable != 1 {
			t.Fatalf("listing %d: gave %d refusals with a request_id and %d without", listing, refusals, unreadable)
		}
		if refusals, unreadable := once(round("the call after, neither confirmed", 7*time.Second)); refusals != 0 || unreadable != 0 {
			t.Fatalf("listing %d: an answer the machine does not keep was given again", listing)
		}
	}
	if ran := w.runs(); ran != nil {
		t.Fatalf("describes and refused acts ran %q", ran)
	}
}

// TestMachinesDroppedTogetherDoNotCallBackTogether: a thousand machines whose
// calls fail in the same instant, as when a deploy drops every held call.
// Their first waits fill the four seconds from one second to five evenly, a
// quarter of them in each, where they were one instant; if the service is
// still down, their next fill nine seconds; and none calls back sooner than
// a second.
func TestMachinesDroppedTogetherDoNotCallBackTogether(t *testing.T) {
	drawn := mathrand.New(mathrand.NewPCG(5, 30))
	const machines = 1000
	for _, round := range []struct {
		bound   time.Duration
		seconds int
	}{{machineActRetryFirst, 4}, {2 * machineActRetryFirst, 9}, {machineActAskLatest, 299}} {
		within := make([]int, round.seconds)
		for range machines {
			wait := machineActRetryWait(round.bound, drawn.Float64())
			if wait < machineActAskSoonest || wait >= round.bound {
				t.Fatalf("a wait of %s under the bound %s", wait, round.bound)
			}
			within[int((wait-machineActAskSoonest)/time.Second)]++
		}
		even := machines / round.seconds
		for second, calls := range within {
			if calls > 2*even+8 || (even >= 100 && calls < even/2) {
				t.Fatalf("under the bound %s, %d of %d machines call back in second %d: %v", round.bound, calls, machines, second+1, within)
			}
		}
	}
	// The ends of the range.
	if low, high := machineActRetryWait(machineActRetryFirst, 0), machineActRetryWait(machineActRetryFirst, 0.999999); low != time.Second || high < 4999*time.Millisecond || high >= 5*time.Second {
		t.Fatalf("the first wait runs from %s to %s", low, high)
	}
}
