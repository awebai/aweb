//go:build unix

package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/strictjson"
)

// The words no file, log or carried byte may hold: every line the stand-in
// prints starts with the first, and the others are what its owner types.
var harnessSecrets = []string{"STANDIN-", "right#code", "wrong#code"}

// loginWorld is an actWorld whose machine signs the stand-in program in, and
// the page of the machine's owner: the reply key whose private half only it
// holds, and everything the machine gave anyone to carry or wrote down.
type loginWorld struct {
	*actWorld
	ctx    context.Context
	logins *harnessLogins
	page   *ecdh.PrivateKey

	mu      sync.Mutex
	carried bytes.Buffer
}

func newLoginWorld(t *testing.T) *loginWorld {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	w := &loginWorld{actWorld: newActWorld(t, ctx), ctx: ctx, logins: standInLogins(t)}
	w.acts.logins = w.logins
	w.acts.logf = func(format string, args ...any) { w.carry(fmt.Sprintf(format, args...)) }
	page, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	w.page = page
	// After each test: nothing the machine logged, gave its service to
	// carry, or wrote under its home, its record of acts or the
	// organisation's directory holds the command's text or the typed line.
	t.Cleanup(func() {
		w.mu.Lock()
		kept := w.carried.String()
		w.mu.Unlock()
		for _, secret := range harnessSecrets {
			if strings.Contains(kept, secret) {
				t.Errorf("what the machine logged or gave to carry holds %q", secret)
			}
		}
		for _, root := range []string{w.machine.Root, w.acts.seen, w.acts.directory} {
			_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
				if err != nil || !entry.Type().IsRegular() {
					return nil
				}
				data, err := os.ReadFile(path)
				for _, secret := range harnessSecrets {
					if err == nil && bytes.Contains(data, []byte(secret)) {
						t.Errorf("%s holds %q", path, secret)
					}
				}
				return nil
			})
		}
	})
	return w
}

// rotateMachineKey makes a new encryption key the machine's active one.
func (w *loginWorld) rotateMachineKey(clock func() time.Time) {
	w.t.Helper()
	self, err := loadStandingIdentity(w.machine, w.person.Resolver)
	if err != nil {
		w.t.Fatal(err)
	}
	if _, err := standinghome.AddEncryptionKey(w.ctx, w.machine.Root, self.key, standinghome.Bound{DIDKey: self.record.DID, DIDAW: self.id}, clock); err != nil {
		w.t.Fatal(err)
	}
}

// publishMachineKey publishes the machine's active key, as its act loop does.
func (w *loginWorld) publishMachineKey() {
	w.t.Helper()
	self, err := loadStandingIdentity(w.machine, w.person.Resolver)
	if err != nil {
		w.t.Fatal(err)
	}
	registry, err := registrysel.Client(w.person.Resolver, self.record.RegistryURL)
	if err != nil {
		w.t.Fatal(err)
	}
	if _, err := prepareRegistryEncryptionKey(w.ctx, w.machine, self.key, self.record.DID, self.record.StableID, registry, self.record.RegistryURL); err != nil {
		w.t.Fatal(err)
	}
}

func (w *loginWorld) carry(text string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.carried.WriteString(text + "\n")
}

func (w *loginWorld) replyKey() string {
	return base64.RawStdEncoding.EncodeToString(w.page.PublicKey().Bytes())
}

// asked gives the machine a signed act, once, and reads its answer under the
// machine's key. What is carried both ways is kept to be searched.
func (w *loginWorld) asked(signed signedMachineAct) awid.MachineActAnswer {
	w.t.Helper()
	given, _, err := w.acts.answer(w.ctx, signed)
	if err != nil {
		w.t.Fatalf("the machine could not answer: %v", err)
	}
	w.carry(signed.Act + signed.Signature + given.Answer + given.Signature)
	answer, err := awid.VerifyMachineActAnswer(given.Answer, given.Signature, w.machineKeyDID)
	if err != nil {
		w.t.Fatalf("the answer is not the machine's: %v", err)
	}
	return *answer
}

// harnessAct is a harness act of the machine's owner, signed and given to
// the machine, with the machine's answer.
func (w *loginWorld) harnessAct(name string, own map[string]any, change func(map[string]any)) (map[string]any, awid.MachineActAnswer) {
	w.t.Helper()
	act := w.act(name, own, change)
	return act, w.asked(w.signed(w.ownerKey, act))
}

// unsignable is an act its own reader refuses, which the library does not
// sign: the machine reads an act's shape before its signature.
func (w *loginWorld) unsignable(name string, own map[string]any, change func(map[string]any)) awid.MachineActAnswer {
	w.t.Helper()
	canonical, err := strictjson.Canonical(w.act(name, own, change))
	if err != nil {
		w.t.Fatal(err)
	}
	return w.asked(signedMachineAct{Act: string(canonical), Signature: "x"})
}

// binding is what the seal of act's answer, or of the line act carries, is
// bound to.
func (w *loginWorld) binding(act map[string]any, toPage bool, loginID string) awid.MachineActSeal {
	binding := awid.MachineActSeal{
		ToPage: toPage, Machine: w.machineID, Owner: w.person.Person.StableID,
		Act: act["act"].(string), RequestID: act["request_id"].(string), LoginID: loginID,
	}
	if after, named := act["after"].(int64); named && toPage && loginID != "" {
		binding.After = &after
	}
	return binding
}

// answered requires an answered act, and opens its text with the page's key.
func (w *loginWorld) answered(act map[string]any, answer awid.MachineActAnswer) (awid.MachineActAnswer, string) {
	w.t.Helper()
	if answer.Outcome != awid.MachineActAnswered || answer.Code != "" || answer.State == "" || answer.RequestID != act["request_id"] {
		w.t.Fatalf("%s answered %+v, want answered", act["act"], answer)
	}
	if answer.Sealed == "" {
		return answer, ""
	}
	text, err := awid.OpenMachineAct(w.page, w.binding(act, true, answer.LoginID), answer.Sealed)
	if err != nil {
		w.t.Fatalf("the answer to %s does not open with the page's key: %v", act["act"], err)
	}
	return answer, string(text)
}

func (w *loginWorld) start(harness string, change func(map[string]any)) (awid.MachineActAnswer, string) {
	w.t.Helper()
	act, answer := w.harnessAct("harness.login.start", map[string]any{"harness": harness, "method": "account", "reply_key": w.replyKey()}, change)
	return w.answered(act, answer)
}

// typed is an input act carrying line, sealed to the machine's published
// encryption key for that act and that sign-in.
func (w *loginWorld) typed(loginID, line string, change func(map[string]any)) (map[string]any, awid.MachineActAnswer) {
	w.t.Helper()
	machine, err := standinghome.LoadActiveEncryptionKey(w.machine.Root)
	if err != nil {
		w.t.Fatal(err)
	}
	to, err := base64.RawStdEncoding.DecodeString(machine.Assertion.EncryptionPublicKey)
	if err != nil {
		w.t.Fatal(err)
	}
	return w.harnessAct("harness.login.input", map[string]any{"login_id": loginID, "reply_key": w.replyKey()}, func(act map[string]any) {
		sealed, err := awid.SealMachineAct(to, w.binding(act, false, loginID), []byte(line))
		if err != nil {
			w.t.Fatal(err)
		}
		act["sealed"] = sealed
		if change != nil {
			change(act)
		}
	})
}

func (w *loginWorld) status(loginID string, after int64) (map[string]any, awid.MachineActAnswer) {
	w.t.Helper()
	return w.harnessAct("harness.login.status", map[string]any{"login_id": loginID, "after": after, "reply_key": w.replyKey()}, nil)
}

func (w *loginWorld) harnessState(harness string) string {
	w.t.Helper()
	act, answer := w.harnessAct("harness.login.status", map[string]any{"harness": harness, "after": int64(0), "reply_key": w.replyKey()}, nil)
	state, text := w.answered(act, answer)
	if state.Sealed != "" || text != "" || state.LoginID != "" {
		w.t.Fatalf("a harness's state carries text: %+v", state)
	}
	return state.State
}

// ends waits for the command of the sign-in of harness to have ended.
func (w *loginWorld) ends(harness string) {
	w.t.Helper()
	w.logins.mu.Lock()
	login := w.logins.current[harness]
	w.logins.mu.Unlock()
	if login == nil {
		w.t.Fatalf("the machine has no sign-in of %s", harness)
	}
	loginEnded(w.t, login)
}

func (w *loginWorld) refusedWith(answer awid.MachineActAnswer, code, what string) {
	w.t.Helper()
	if answer.Outcome != awid.MachineActRefused || answer.Code != code || answer.State != "" || answer.Sealed != "" {
		w.t.Fatalf("%s: answered %s %s, want refused %s", what, answer.Outcome, answer.Code, code)
	}
}

// TestAMachineSignsAHarnessInForItsOwner: the owner's signed acts start the
// harness's own sign-in command, type one line into it, read its text by a
// cursor, and sign the harness out; the text opens only with the private
// half of the act's reply key, and nothing carried or written holds it.
func TestAMachineSignsAHarnessInForItsOwner(t *testing.T) {
	w := newLoginWorld(t)
	if state := w.harnessState("standin"); state != awid.HarnessNotSignedIn {
		t.Fatalf("before any sign-in the harness is %s", state)
	}

	started, _ := w.start("standin", nil)
	if started.State != awid.HarnessLoginRunning || started.SignedIn != nil || len(started.LoginID) != 22 || *started.From != 0 {
		t.Fatalf("a start answered %+v", started)
	}
	if state := w.harnessState("standin"); state != awid.HarnessSigningIn {
		t.Fatalf("while its sign-in runs the harness is %s", state)
	}
	act, answer := w.typed(started.LoginID, "right#code", nil)
	typed, _ := w.answered(act, answer)
	if typed.LoginID != started.LoginID || typed.From == nil || typed.End == nil {
		t.Fatalf("an input answered %+v", typed)
	}
	w.ends("standin")

	// The whole text, from the start, and then again from a cursor: asked
	// again at the same cursor, the same bytes.
	const whole = "STANDIN-LINK https://vendor.example/authorize?standin\nSTANDIN-PROMPT Paste code here if prompted > STANDIN-DONE signed in\n"
	act, answer = w.status(started.LoginID, 0)
	all, text := w.answered(act, answer)
	if all.State != awid.HarnessLoginEndedOK || all.SignedIn == nil || !*all.SignedIn || text != whole || *all.From != 0 || *all.End != int64(len(whole)) {
		t.Fatalf("the ended sign-in answered %+v with %q", all, text)
	}
	for range 2 {
		act, answer = w.status(started.LoginID, 54)
		rest, text := w.answered(act, answer)
		if text != whole[54:] || *rest.From != 54 || *rest.End != *all.End {
			t.Fatalf("after 54: %+v with %q", rest, text)
		}
	}

	// The body opens with the reply key's private half and with no other,
	// and not as the answer to another request.
	other, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := awid.OpenMachineAct(other, w.binding(act, true, started.LoginID), answer.Sealed); err == nil {
		t.Fatal("the answer opened with a key that is not the reply key's")
	}
	moved := w.binding(act, true, started.LoginID)
	moved.RequestID = newActID(t)
	if _, err := awid.OpenMachineAct(w.page, moved, answer.Sealed); err == nil {
		t.Fatal("the sealed body opened as the answer to another request")
	}

	if state := w.harnessState("standin"); state != awid.HarnessSignedIn {
		t.Fatalf("after its sign-in the harness is %s", state)
	}

	// Already signed in: a second sign-in needs the act to say replace.
	_, answer = w.harnessAct("harness.login.start", map[string]any{"harness": "standin", "method": "account", "reply_key": w.replyKey()}, nil)
	w.refusedWith(answer, awid.MachineActAlreadySignedIn, "a sign-in on a machine already signed in")
	again, _ := w.start("standin", func(act map[string]any) { act["replace"] = true })
	if again.LoginID == started.LoginID || again.State != awid.HarnessLoginRunning {
		t.Fatalf("a sign-in to replace answered %+v", again)
	}

	// The wrong line: the command ends otherwise, and its own words say why.
	_, answer = w.typed(again.LoginID, "wrong#code", nil)
	if answer.Outcome != awid.MachineActAnswered {
		t.Fatalf("the wrong line was not written: %s %s", answer.Outcome, answer.Code)
	}
	w.ends("standin")
	act, answer = w.status(again.LoginID, 0)
	failed, text := w.answered(act, answer)
	if failed.State != awid.HarnessLoginEndedFailed || failed.SignedIn == nil || !strings.HasSuffix(text, "STANDIN-REFUSED that code wasn't accepted\n") {
		t.Fatalf("after the wrong line: %+v with %q", failed, text)
	}

	// Signing out is the harness's own command, and its text.
	act, answer = w.harnessAct("harness.logout", map[string]any{"harness": "standin", "reply_key": w.replyKey()}, nil)
	out, text := w.answered(act, answer)
	if out.State != awid.HarnessLoginEndedOK || text != "STANDIN-LOGOUT signed out\n" || out.LoginID != "" || out.From != nil {
		t.Fatalf("a sign-out answered %+v with %q", out, text)
	}
	if state := w.harnessState("standin"); state != awid.HarnessNotSignedIn {
		t.Fatalf("after its sign-out the harness is %s", state)
	}

	// A sign-in that prints and waits is cancelled by its owner.
	device, _ := w.start("device", nil)
	act, answer = w.harnessAct("harness.login.cancel", map[string]any{"login_id": device.LoginID}, nil)
	cancelled, _ := w.answered(act, answer)
	if cancelled.State != awid.HarnessLoginCancelled || cancelled.Sealed != "" || cancelled.LoginID != device.LoginID {
		t.Fatalf("a cancel answered %+v", cancelled)
	}

	// The same act again is given the same answer, and nothing runs twice.
	startAct := w.act("harness.login.start", map[string]any{"harness": "device", "method": "account", "reply_key": w.replyKey()}, nil)
	first := w.asked(w.signed(w.ownerKey, startAct))
	second := w.asked(w.signed(w.ownerKey, startAct))
	if first.Outcome != awid.MachineActAnswered || first.Sealed == "" || second.Sealed != first.Sealed || second.LoginID != first.LoginID {
		t.Fatalf("the same start twice: %+v then %+v", first, second)
	}
}

// TestAMachineRefusesAHarnessAct: each refusal of a harness act, with
// nothing run.
func TestAMachineRefusesAHarnessAct(t *testing.T) {
	w := newLoginWorld(t)
	start := map[string]any{"harness": "device", "method": "account", "reply_key": w.replyKey()}
	for name, c := range map[string]struct {
		change func(map[string]any)
		code   string
	}{
		"a method outside the list":                        {func(a map[string]any) { a["method"] = "password" }, awid.MachineActMethodUnsupported},
		"a harness outside the list":                       {func(a map[string]any) { a["harness"] = "nonesuch" }, awid.MachineActHarnessUnsupported},
		"a reply key that gives an all-zero shared secret": {func(a map[string]any) { a["reply_key"] = base64.RawStdEncoding.EncodeToString(make([]byte, 32)) }, awid.MachineActMalformed},
	} {
		_, answer := w.harnessAct("harness.login.start", start, c.change)
		w.refusedWith(answer, c.code, name)
	}
	for name, change := range map[string]func(map[string]any){
		"a field that is not a start's":  func(a map[string]any) { a["command"] = "sh" },
		"a team, which an agent act has": func(a map[string]any) { a["team_id"] = w.team() },
		"no reply key":                   func(a map[string]any) { delete(a, "reply_key") },
		"replace that is false":          func(a map[string]any) { a["replace"] = false },
		"a reply key of 31 bytes":        func(a map[string]any) { a["reply_key"] = base64.RawStdEncoding.EncodeToString(make([]byte, 31)) },
	} {
		w.refusedWith(w.unsignable("harness.login.start", start, change), awid.MachineActMalformed, name)
	}
	if state := w.harnessState("device"); state != awid.HarnessNotSignedIn {
		t.Fatalf("a refused start left the harness %s", state)
	}

	running, _ := w.start("device", nil)
	_, answer := w.harnessAct("harness.login.start", start, nil)
	w.refusedWith(answer, awid.MachineActLoginInProgress, "a second sign-in while one runs")
	_, answer = w.harnessAct("harness.logout", map[string]any{"harness": "device", "reply_key": w.replyKey()}, nil)
	w.refusedWith(answer, awid.MachineActLoginInProgress, "a sign-out while a sign-in runs")
	_, answer = w.typed(running.LoginID, "right#code", nil)
	w.refusedWith(answer, awid.MachineActMethodUnsupported, "a line for a command that takes none")
	_, answer = w.status("AAAAAAAAAAAAAAAAAAAAAA", 0)
	w.refusedWith(answer, awid.MachineActLoginUnknown, "the status of a sign-in nobody started")
	_, answer = w.harnessAct("harness.login.cancel", map[string]any{"login_id": "AAAAAAAAAAAAAAAAAAAAAA"}, nil)
	w.refusedWith(answer, awid.MachineActLoginUnknown, "the cancel of a sign-in nobody started")
	w.refusedWith(w.unsignable("harness.login.status", map[string]any{"after": int64(0), "reply_key": w.replyKey()}, nil),
		awid.MachineActMalformed, "a status of neither a sign-in nor a harness")
	w.refusedWith(w.unsignable("harness.login.status", map[string]any{"login_id": running.LoginID, "harness": "device", "after": int64(0), "reply_key": w.replyKey()}, nil),
		awid.MachineActMalformed, "a status of both a sign-in and a harness")

	// A typed line reaches the command only when it is sealed to this
	// machine for this act and this sign-in.
	typing, _ := w.start("standin", nil)
	_, answer = w.typed(typing.LoginID, "right#code", func(act map[string]any) { act["request_id"] = newActID(t) })
	w.refusedWith(answer, awid.MachineActSealInvalid, "a sealed line moved to another request_id")
	machine, err := standinghome.LoadActiveEncryptionKey(w.machine.Root)
	if err != nil {
		t.Fatal(err)
	}
	_, answer = w.typed(typing.LoginID, "right#code", func(act map[string]any) {
		elsewhere := w.binding(act, false, running.LoginID)
		act["sealed"], err = awid.SealMachineAct(machine.Private.PublicKey().Bytes(), elsewhere, []byte("right#code"))
		if err != nil {
			t.Fatal(err)
		}
	})
	w.refusedWith(answer, awid.MachineActSealInvalid, "an input whose seal names another login_id")
	_, answer = w.typed(typing.LoginID, "right#code", func(act map[string]any) {
		act["sealed"], err = awid.SealMachineAct(w.page.PublicKey().Bytes(), w.binding(act, false, typing.LoginID), []byte("right#code"))
		if err != nil {
			t.Fatal(err)
		}
	})
	w.refusedWith(answer, awid.MachineActSealInvalid, "a line sealed to a key that is not the machine's")

	// The machine replaces its encryption key: a line sealed to the key
	// before is refused as that, and is not written.
	w.rotateMachineKey(time.Now)
	_, answer = w.typed(typing.LoginID, "right#code", func(act map[string]any) {
		act["sealed"], err = awid.SealMachineAct(machine.Private.PublicKey().Bytes(), w.binding(act, false, typing.LoginID), []byte("right#code"))
		if err != nil {
			t.Fatal(err)
		}
	})
	w.refusedWith(answer, awid.MachineActSealKeyStale, "a line sealed to the key the machine has replaced")
	// The new key is not yet published, so no page can have read it: a
	// line sealed to it is not taken until it is. Every other act is
	// answered meanwhile.
	_, answer = w.typed(typing.LoginID, "right#code", nil)
	w.refusedWith(answer, awid.MachineActSealKeyUnavailable, "a line sealed to a key the machine has not published")
	// None of those lines was written: the command still waits for its line.
	act, answer := w.status(typing.LoginID, 0)
	if waiting, _ := w.answered(act, answer); waiting.State != awid.HarnessLoginRunning {
		t.Fatalf("a refused line reached the command: %+v", waiting)
	}
	w.publishMachineKey()

	// Ended: no more lines, and no cancel.
	_, answer = w.typed(typing.LoginID, "wrong#code", nil)
	if answer.Outcome != awid.MachineActAnswered {
		t.Fatalf("a line sealed to the machine's new key: %s %s", answer.Outcome, answer.Code)
	}
	w.ends("standin")
	_, answer = w.typed(typing.LoginID, "right#code", nil)
	w.refusedWith(answer, awid.MachineActLoginEnded, "a line for an ended sign-in")
	_, answer = w.harnessAct("harness.login.cancel", map[string]any{"login_id": typing.LoginID}, nil)
	w.refusedWith(answer, awid.MachineActLoginEnded, "the cancel of an ended sign-in")
}

// TestAMachineStopsAHarnessSignInAtItsLimit: a sign-in command still running
// at its limit is stopped by the PID that was started, and forgotten.
func TestAMachineStopsAHarnessSignInAtItsLimit(t *testing.T) {
	w := newLoginWorld(t)
	w.logins.limit = 300 * time.Millisecond
	started, _ := w.start("device", nil)
	w.logins.mu.Lock()
	login := w.logins.current["device"]
	w.logins.mu.Unlock()
	if login == nil || login.id != started.LoginID || processGone(login.pid) {
		t.Fatalf("the sign-in the act started is not running: %+v", login)
	}
	loginEnded(t, login)
	if !processGone(login.pid) {
		t.Fatalf("the command started as PID %d still runs after its limit", login.pid)
	}
	// Its owner is told it was stopped, with none of its text.
	act, answer := w.status(started.LoginID, 0)
	stopped, text := w.answered(act, answer)
	if stopped.State != awid.HarnessLoginStopped || stopped.SignedIn == nil || *stopped.SignedIn || text != "" {
		t.Fatalf("a sign-in stopped at its limit answered %+v with %q", stopped, text)
	}
	// The harness is free for a new sign-in.
	if again, _ := w.start("device", nil); again.LoginID == started.LoginID {
		t.Fatal("a new sign-in was given the stopped one's id")
	}
}
