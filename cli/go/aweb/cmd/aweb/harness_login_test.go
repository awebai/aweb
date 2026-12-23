//go:build unix

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/strictjson"
)

const (
	loginOwner = "did:aw:owner"
	// loginTestLimit bounds every wait of these tests on an event.
	loginTestLimit = 30 * time.Second
)

// standInLogins is the sign-ins of a machine whose closed list holds the
// stand-in program in place of a harness: "standin" reads a typed line,
// "device" prints and waits, "environment" prints what it was run with,
// and "terminal" refuses to run without a terminal, which only the entry of
// that name gives it.
func standInLogins(t *testing.T) *harnessLogins {
	t.Helper()
	program, err := filepath.Abs(filepath.Join("testdata", "harness-standin", "standin.sh"))
	if err != nil {
		t.Fatal(err)
	}
	commands := func(method string, typed bool) harnessCommands {
		return harnessCommands{
			methods: map[string]harnessMethod{"account": {command: []string{program, method}, typed: typed}},
			status:  []string{program, "status"}, logout: []string{program, "logout"},
		}
	}
	terminal := commands("terminal", false)
	terminal.methods["account"] = harnessMethod{command: []string{program, "terminal"}, terminal: true}
	forksTerminal := commands("forksterminal", false)
	forksTerminal.methods["account"] = harnessMethod{command: []string{program, "forksterminal"}, terminal: true}
	held := commands("waits", false)
	held.status = []string{program, "held"}
	leavesPipes := commands("leaves", false)
	leavesPipes.status = []string{program, "held"}
	leaves := commands("leaves", false)
	leaves.methods["account"] = harnessMethod{command: []string{program, "leaves"}, terminal: true}
	leaves.status = []string{program, "held"}
	// A harness that is not on this machine, as a listed harness is named:
	// by its command's name alone. And one whose command is there and
	// cannot be run.
	absent := harnessCommands{
		methods: map[string]harnessMethod{"account": {command: []string{"aweb-standin-absent-harness", "login"}}},
		status:  []string{"aweb-standin-absent-harness", "status"}, logout: []string{"aweb-standin-absent-harness", "logout"},
	}
	broken := commands("waits", false)
	broken.methods["account"] = harnessMethod{command: []string{filepath.Join(filepath.Dir(program), "no-interpreter"), "login"}}
	unrunnable := commands("waits", false)
	unrunnable.methods["account"] = harnessMethod{command: []string{filepath.Join(filepath.Dir(program), "not-a-program"), "login"}}
	logins := newHarnessLogins(map[string]harnessCommands{
		"standin": commands("signin", true), "device": commands("waits", false), "environment": commands("environment", false),
		"terminal": terminal, "noterminal": commands("terminal", false), "held": held, "absent": absent, "broken": broken, "unrunnable": unrunnable,
		"forks": commands("forks", false), "forksterminal": forksTerminal, "stubborn": commands("stubborn", false), "leaves": leaves, "leavespipes": leavesPipes,
	}, canonicalDir(t), time.Now, t.Logf)
	t.Cleanup(logins.stop)
	return logins
}

// loginEnded waits for the sign-in's command to have ended and the harness
// to have been asked for its status.
func loginEnded(t *testing.T, login *harnessLogin) {
	t.Helper()
	select {
	case <-login.done:
	case <-time.After(loginTestLimit):
		t.Fatalf("the sign-in command did not end within %s", loginTestLimit)
	}
}

func loginText(login *harnessLogin) string {
	_, text, _ := login.output.read(0)
	return string(text)
}

func loginStarted(t *testing.T, logins *harnessLogins, harness string, replace bool) *harnessLogin {
	t.Helper()
	login, err := logins.start(t.Context(), loginOwner, harness, "account", replace)
	if err != nil {
		t.Fatalf("the sign-in did not start: %v", err)
	}
	return login
}

// loginTyped types line into the sign-in, which must take it.
func loginTyped(t *testing.T, logins *harnessLogins, login *harnessLogin, line string) {
	t.Helper()
	if _, err := logins.input(loginOwner, login.id, []byte(line)); err != nil {
		t.Fatalf("the typed line was refused: %v", err)
	}
}

func loginRefused(t *testing.T, err error, code, what string) {
	t.Helper()
	if strictjson.Code(err) != code {
		t.Fatalf("%s: %v, want %s", what, err, code)
	}
}

func processGone(pid int) bool { return errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) }

func TestAHarnessSignInRunsTheCommandAndCarriesItsText(t *testing.T) {
	logins := standInLogins(t)
	login := loginStarted(t, logins, "standin", false)
	if state, signedIn := login.standing(); state != awid.HarnessLoginRunning || signedIn != nil {
		t.Fatalf("a command waiting for its line is %s, %v", state, signedIn)
	}
	line := []byte("right#code")
	if _, err := logins.input(loginOwner, login.id, line); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(line, make([]byte, len(line))) {
		t.Fatalf("the typed line was kept after it was written: %q", line)
	}
	loginEnded(t, login)
	if state, signedIn := login.standing(); state != awid.HarnessLoginEndedOK || signedIn == nil || !*signedIn {
		t.Fatalf("after the right line the sign-in is %s, %v", state, signedIn)
	}
	want := "STANDIN-LINK https://vendor.example/authorize?standin\nSTANDIN-PROMPT Paste code here if prompted > STANDIN-DONE signed in\n"
	if text := loginText(login); text != want {
		t.Fatalf("the command's text was not carried as printed: %q", text)
	}
	_, err := logins.input(loginOwner, login.id, []byte("more"))
	loginRefused(t, err, awid.MachineActLoginEnded, "a line for an ended sign-in")
	if state, err := logins.signedIn(t.Context(), "standin"); state != awid.HarnessSignedIn || err != nil {
		t.Fatalf("the harness's own status says %s, %v", state, err)
	}
}

func TestAHarnessSignInEndsOtherwiseOnTheWrongLine(t *testing.T) {
	logins := standInLogins(t)
	login := loginStarted(t, logins, "standin", false)
	loginTyped(t, logins, login, "wrong")
	loginEnded(t, login)
	if state, signedIn := login.standing(); state != awid.HarnessLoginEndedFailed || signedIn == nil || *signedIn {
		t.Fatalf("after the wrong line the sign-in is %s, %v", state, signedIn)
	}
	// What the command wrote on its standard error is its text too.
	if text := loginText(login); !strings.HasSuffix(text, "> STANDIN-REFUSED that code wasn't accepted\n") {
		t.Fatalf("the command's text: %q", text)
	}
}

func TestAHarnessSignInIsOneAtATimeAndOnlyItsOwners(t *testing.T) {
	logins := standInLogins(t)
	login := loginStarted(t, logins, "device", false)
	_, err := logins.start(t.Context(), loginOwner, "device", "account", false)
	loginRefused(t, err, awid.MachineActLoginInProgress, "a second sign-in while one runs")
	_, err = logins.start(t.Context(), loginOwner, "device", "account", true)
	loginRefused(t, err, awid.MachineActLoginInProgress, "a second sign-in, to replace, while one runs")
	_, err = logins.start(t.Context(), loginOwner, "device", "password", false)
	loginRefused(t, err, awid.MachineActMethodUnsupported, "a method outside the list")
	_, err = logins.start(t.Context(), loginOwner, "nonesuch", "account", false)
	loginRefused(t, err, awid.MachineActHarnessUnsupported, "a harness outside the list")
	_, err = logins.find("did:aw:another", login.id)
	loginRefused(t, err, awid.MachineActLoginUnknown, "another owner asking for the sign-in")
	_, err = logins.find(loginOwner, "AAAAAAAAAAAAAAAAAAAAAA")
	loginRefused(t, err, awid.MachineActLoginUnknown, "an id nobody was given")
	_, err = logins.input(loginOwner, login.id, []byte("line"))
	loginRefused(t, err, awid.MachineActMethodUnsupported, "a line for a command whose standard input is closed")
	if state, err := logins.signedIn(t.Context(), "device"); state != awid.HarnessSigningIn || err != nil {
		t.Fatalf("the harness's state while its sign-in runs: %s, %v", state, err)
	}
	_, _, err = logins.logout(t.Context(), "device")
	loginRefused(t, err, awid.MachineActLoginInProgress, "a sign-out while a sign-in runs")
	// A sign-in of another harness is not held up by this one.
	other := loginStarted(t, logins, "standin", false)
	if other.id == login.id || len(other.id) != 22 {
		t.Fatalf("sign-in ids %q and %q", login.id, other.id)
	}
}

func TestAHarnessSignInIsCancelledByItsPID(t *testing.T) {
	logins := standInLogins(t)
	login := loginStarted(t, logins, "device", false)
	if processGone(login.pid) {
		t.Fatal("the command is not running")
	}
	cancelled, err := logins.cancel(loginOwner, login.id)
	if err != nil {
		t.Fatal(err)
	}
	if state, _ := cancelled.standing(); state != awid.HarnessLoginCancelled {
		t.Fatalf("a cancelled sign-in is %s", state)
	}
	if !processGone(login.pid) {
		t.Fatalf("the command started as PID %d still runs after its cancel", login.pid)
	}
	_, err = logins.cancel(loginOwner, login.id)
	loginRefused(t, err, awid.MachineActLoginEnded, "a second cancel")
	// A cancelled sign-in no longer holds its harness.
	loginStarted(t, logins, "device", false)
}

// TestAHarnessSignInIsStoppedAtItsLimit: a sign-in command that still runs
// at its limit is ended by its PID and its text is gone at once. The
// sign-in itself is remembered a while longer, as stopped, so that its
// owner reads that it ran out of time and not that it never was.
func TestAHarnessSignInIsStoppedAtItsLimit(t *testing.T) {
	logins := standInLogins(t)
	type later struct {
		after time.Duration
		run   func()
	}
	var waiting []later
	logins.after = func(d time.Duration, f func()) { waiting = append(waiting, later{d, f}) }
	login := loginStarted(t, logins, "device", false)
	if processGone(login.pid) || len(waiting) != 1 || waiting[0].after != harnessLoginLimit {
		t.Fatalf("the command is not running, or is not to be stopped after %s: %+v", harnessLoginLimit, waiting)
	}
	waiting[0].run()
	loginEnded(t, login)
	if !processGone(login.pid) {
		t.Fatalf("the command started as PID %d still runs after its limit", login.pid)
	}
	if text := loginText(login); text != "" {
		t.Fatalf("the text of a sign-in stopped at its limit is kept: %q", text)
	}
	kept, err := logins.find(loginOwner, login.id)
	if err != nil {
		t.Fatalf("a sign-in stopped at its limit: %v", err)
	}
	if state, signedIn := kept.standing(); state != awid.HarnessLoginStopped || signedIn == nil || *signedIn {
		t.Fatalf("a sign-in stopped at its limit is %s, %v", state, signedIn)
	}
	_, err = logins.input(loginOwner, login.id, []byte("line"))
	loginRefused(t, err, awid.MachineActLoginEnded, "a line for a stopped sign-in")
	// The harness is free for another sign-in meanwhile, and the stopped
	// one is forgotten after the time an ended one is kept.
	if len(waiting) != 2 || waiting[1].after != harnessLoginKept {
		t.Fatalf("a stopped sign-in is forgotten after %s: %+v", harnessLoginKept, waiting)
	}
	waiting[1].run()
	_, err = logins.find(loginOwner, login.id)
	loginRefused(t, err, awid.MachineActLoginUnknown, "a forgotten sign-in")
}

// TestAHarnessCommandThatHangsHoldsNoOtherHarness: while one harness's
// status command does not answer, another harness's sign-in is read and
// cancelled as ever.
func TestAHarnessCommandThatHangsHoldsNoOtherHarness(t *testing.T) {
	logins := standInLogins(t)
	gate := filepath.Join(logins.home, ".standin-gate")
	if err := syscall.Mkfifo(gate, 0o600); err != nil {
		t.Fatal(err)
	}
	login := loginStarted(t, logins, "device", false)
	asked := make(chan string, 1)
	go func() {
		state, _ := logins.signedIn(context.Background(), "held")
		asked <- state
	}()
	// The gate opens for writing once the status command waits at it.
	opened := make(chan *os.File, 1)
	go func() {
		file, err := os.OpenFile(gate, os.O_WRONLY, 0)
		if err != nil {
			t.Error(err)
		}
		opened <- file
	}()
	var held *os.File
	select {
	case held = <-opened:
		defer held.Close()
	case <-time.After(loginTestLimit):
		t.Fatal("the status command did not reach its gate")
	}
	done := make(chan error, 1)
	go func() {
		if state, err := logins.signedIn(context.Background(), "device"); state != awid.HarnessSigningIn || err != nil {
			done <- fmt.Errorf("the other harness is %s, %v", state, err)
			return
		}
		_, err := logins.cancel(loginOwner, login.id)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(loginTestLimit):
		t.Fatal("a status command that hangs held another harness's sign-in")
	}
	if state, _ := login.standing(); state != awid.HarnessLoginCancelled || !processGone(login.pid) {
		t.Fatalf("the other harness's sign-in is %s", state)
	}
	if _, err := held.WriteString("released\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case state := <-asked:
		if state != awid.HarnessNotSignedIn {
			t.Fatalf("the held harness is %q", state)
		}
	case <-time.After(loginTestLimit):
		t.Fatal("the released status command did not answer")
	}
}

func TestAnEndedHarnessSignInIsForgotten(t *testing.T) {
	logins := standInLogins(t)
	// The clock of this test: what is to run later, and after how long.
	type later struct {
		after time.Duration
		run   func()
	}
	var waiting []later
	logins.after = func(d time.Duration, f func()) { waiting = append(waiting, later{d, f}) }
	login := loginStarted(t, logins, "standin", false)
	loginTyped(t, logins, login, "wrong")
	loginEnded(t, login)
	if len(waiting) != 2 || waiting[0].after != harnessLoginLimit || waiting[1].after != harnessLoginKept {
		t.Fatalf("a sign-in is stopped after %s and, ended, forgotten after %s: %+v", harnessLoginLimit, harnessLoginKept, waiting)
	}
	if _, err := logins.find(loginOwner, login.id); err != nil {
		t.Fatalf("an ended sign-in is kept for a while: %v", err)
	}
	waiting[1].run()
	_, err := logins.find(loginOwner, login.id)
	loginRefused(t, err, awid.MachineActLoginUnknown, "a forgotten sign-in")
	if text := loginText(login); text != "" {
		t.Fatalf("the text of a forgotten sign-in is kept: %q", text)
	}
	// The limit, reached after the end, stops nothing and changes nothing.
	waiting[0].run()
	if state, _ := login.standing(); state != awid.HarnessLoginEndedFailed {
		t.Fatalf("the limit changed an ended sign-in to %s", state)
	}
}

func TestAHarnessAlreadySignedInIsNotSignedInAgainUnasked(t *testing.T) {
	logins := standInLogins(t)
	login := loginStarted(t, logins, "standin", false)
	loginTyped(t, logins, login, "right#code")
	loginEnded(t, login)
	_, err := logins.start(t.Context(), loginOwner, "standin", "account", false)
	loginRefused(t, err, awid.MachineActAlreadySignedIn, "a sign-in on a machine already signed in")
	if _, err := logins.find(loginOwner, login.id); err != nil {
		t.Fatalf("a refused sign-in dropped the ended one: %v", err)
	}
	again := loginStarted(t, logins, "standin", true)
	_, err = logins.find(loginOwner, login.id)
	loginRefused(t, err, awid.MachineActLoginUnknown, "the sign-in a new one replaced")
	if text := loginText(login); text != "" {
		t.Fatalf("the text of a replaced sign-in is kept: %q", text)
	}

	// Signing out is the harness's own command, and its text.
	if _, err := logins.cancel(loginOwner, again.id); err != nil {
		t.Fatal(err)
	}
	state, text, err := logins.logout(t.Context(), "standin")
	if state != awid.HarnessLoginEndedOK || err != nil || string(text) != "STANDIN-LOGOUT signed out\n" {
		t.Fatalf("sign-out answered %s, %v, %q", state, err, text)
	}
	// What a sign-out changed is not answered from before it.
	if state, _ := logins.signedIn(t.Context(), "standin"); state != awid.HarnessNotSignedIn {
		t.Fatalf("after its sign-out the harness is %s", state)
	}
}

func TestAHarnessSignInRunsWithHomeUserAndPathOnly(t *testing.T) {
	t.Setenv("AWEB_STANDIN_PLANTED", "planted")
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	logins := standInLogins(t)
	login := loginStarted(t, logins, "environment", false)
	loginEnded(t, login)
	want := "STANDIN-ENV home=" + logins.home + " user=" + current.Username + " path=set planted=none pwd=" + logins.home + "\n"
	if text := loginText(login); text != want {
		t.Fatalf("the command ran with %q, want %q", text, want)
	}
}

func TestAHarnessStatusIsNotRunMoreThanOnceASecond(t *testing.T) {
	logins := standInLogins(t)
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	logins.now = func() time.Time { return now }
	if state, _ := logins.signedIn(t.Context(), "standin"); state != awid.HarnessNotSignedIn {
		t.Fatal(state)
	}
	// The harness is signed in behind the service's back: asked again in
	// the same second, the last answer is given, and the command not run.
	writeFileMode(t, filepath.Join(logins.home, ".standin-signed-in"), "", 0o600)
	now = now.Add(999 * time.Millisecond)
	if state, _ := logins.signedIn(t.Context(), "standin"); state != awid.HarnessNotSignedIn {
		t.Fatalf("asked again within a second the status command ran again: %s", state)
	}
	now = now.Add(time.Millisecond)
	if state, _ := logins.signedIn(t.Context(), "standin"); state != awid.HarnessSignedIn {
		t.Fatalf("a second later: %s", state)
	}
}

func TestAHarnessOutputIsReadByACursorAndBounded(t *testing.T) {
	var output harnessOutput
	_, _ = output.Write([]byte("0123456789"))
	for _, c := range []struct {
		after     int64
		from, end int64
		text      string
	}{{0, 0, 10, "0123456789"}, {4, 4, 10, "456789"}, {10, 10, 10, ""}, {99, 10, 10, ""}, {-1, 0, 10, "0123456789"}} {
		from, text, end := output.read(c.after)
		if from != c.from || end != c.end || string(text) != c.text {
			t.Errorf("after %d: from %d, %q, end %d", c.after, from, text, end)
		}
		// Asked again at the same cursor, the same bytes.
		if again, same, _ := output.read(c.after); again != from || !bytes.Equal(same, text) {
			t.Errorf("after %d, asked again: from %d, %q", c.after, again, same)
		}
	}
	_, _ = output.Write(bytes.Repeat([]byte("x"), harnessOutputKept))
	from, text, end := output.read(4)
	if from != 10 || end != 10+harnessOutputKept || len(text) != harnessOutputKept || text[0] != 'x' {
		t.Fatalf("beyond its bound the oldest bytes go, and the answer says so: from %d, %d bytes, end %d", from, len(text), end)
	}
}

func TestAHarnessSignInThatNeedsATerminalIsGivenOne(t *testing.T) {
	logins := standInLogins(t)
	// The command as every other entry runs it: it refuses.
	without := loginStarted(t, logins, "noterminal", false)
	loginEnded(t, without)
	if state, _ := without.standing(); state != awid.HarnessLoginEndedFailed || loginText(without) != "STANDIN-NOTTY requires an interactive terminal\n" {
		t.Fatalf("without a terminal the stand-in is %s, %q", state, loginText(without))
	}
	// Under an entry that asks for a pseudo-terminal it runs, 200 columns
	// wide, and what it prints is carried byte for byte: the terminal's line
	// ends and the escape sequence are text, and nothing reads them.
	login := loginStarted(t, logins, "terminal", false)
	_, err := logins.input(loginOwner, login.id, []byte("line"))
	loginRefused(t, err, awid.MachineActMethodUnsupported, "a line for a command under a pseudo-terminal")
	loginEnded(t, login)
	want := "STANDIN-TTY 200 columns\r\nSTANDIN-ESC \x1b[31mred\x1b[0m\r\n"
	if state, _ := login.standing(); state != awid.HarnessLoginEndedOK || loginText(login) != want {
		t.Fatalf("under a pseudo-terminal the stand-in is %s, %q, want %q", state, loginText(login), want)
	}
}

// TestAHarnessThatIsNotInstalledIsSaidToBe: a sign-in, a status or a
// sign-out of a listed harness whose command is not on this machine fails
// as that, and not as a command that could not be started or did not
// answer, so that its owner reads that the harness is not installed.
func TestAHarnessThatIsNotInstalledIsSaidToBe(t *testing.T) {
	logins := standInLogins(t)
	failed := func(err error, code, what string) {
		t.Helper()
		var failure harnessFailure
		if !errors.As(err, &failure) || string(failure) != code {
			t.Errorf("%s: %v, want the failure %s", what, err, code)
		}
	}
	_, err := logins.start(t.Context(), loginOwner, "absent", "account", true)
	failed(err, harnessNotInstalled, "a sign-in of a harness that is not installed")
	_, err = logins.start(t.Context(), loginOwner, "absent", "account", false)
	failed(err, harnessNotInstalled, "a sign-in that first asks the status of a harness that is not installed")
	_, err = logins.signedIn(t.Context(), "absent")
	failed(err, harnessNotInstalled, "the status of a harness that is not installed")
	_, _, err = logins.logout(t.Context(), "absent")
	failed(err, harnessNotInstalled, "the sign-out of a harness that is not installed")
	// The machine says the same without running anything.
	for harness, want := range map[string]bool{"absent": false, "standin": true, "broken": true, "unlisted": false} {
		if got := logins.installed(harness); got != want {
			t.Errorf("installed(%s) is %v", harness, got)
		}
	}
	// A file that is there and is not a command this machine would run is
	// not an installed harness: one that may not be executed, and one that
	// is found only because the PATH names the directory the service is in.
	_, err = logins.start(t.Context(), loginOwner, "unrunnable", "account", true)
	failed(err, harnessNotInstalled, "a sign-in whose command may not be executed")
	here := t.TempDir()
	if err := os.WriteFile(filepath.Join(here, "aweb-standin-here"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(here)
	t.Setenv("PATH", ".")
	if harnessInstalled("aweb-standin-here") {
		t.Error("a file in the directory the service is in is said to be an installed harness")
	}
	// A command that is found and cannot be started is another failure:
	// here a script whose interpreter is not on the machine.
	_, err = logins.start(t.Context(), loginOwner, "broken", "account", true)
	failed(err, machineActNotLaunched, "a sign-in whose command cannot be started")
}

// loginForked starts a sign-in whose command is a wrapper, and returns it
// and the PID of the wrapper's child once the wrapper has said it.
func loginForked(t *testing.T, logins *harnessLogins, harness string, replace bool) (*harnessLogin, int) {
	t.Helper()
	said := filepath.Join(logins.home, ".standin-child")
	if err := syscall.Mkfifo(said, 0o600); err != nil {
		t.Fatal(err)
	}
	login := loginStarted(t, logins, harness, replace)
	read := make(chan int, 1)
	go func() {
		data, _ := os.ReadFile(said)
		child, _ := strconv.Atoi(strings.TrimSpace(string(data)))
		read <- child
	}()
	select {
	case child := <-read:
		if child <= 0 || child == login.pid || processGone(child) {
			t.Fatalf("the wrapper's child is PID %d, beside the command's %d", child, login.pid)
		}
		return login, child
	case <-time.After(loginTestLimit):
		t.Fatal("the wrapper did not say its child")
		return nil, 0
	}
}

// until waits for what is true once the machine has acted, within a limit.
func until(t *testing.T, what string, is func() bool) {
	t.Helper()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for limit := time.After(10 * time.Second); !is(); {
		select {
		case <-tick.C:
		case <-limit:
			t.Fatalf("not within 10s: %s", what)
		}
	}
}

// TestAHarnessSignInIsEndedWithWhatItStarted: an installed command may be a
// wrapper whose child is what signs in. A cancel, the limit and a service
// that stops each end the process group the machine started, under pipes
// and under a pseudo-terminal, so the child does not go on to sign in after
// its owner cancelled. Only that group is signalled: no process the machine
// did not start. Each returns only once nothing of the group is left.
func TestAHarnessSignInIsEndedWithWhatItStarted(t *testing.T) {
	for name, c := range map[string]struct {
		harness string
		end     func(*harnessLogins, *harnessLogin, func())
	}{
		"cancelled": {"forks", func(l *harnessLogins, login *harnessLogin, _ func()) {
			if _, err := l.cancel(loginOwner, login.id); err != nil {
				t.Fatal(err)
			}
		}},
		"cancelled, under a pseudo-terminal": {"forksterminal", func(l *harnessLogins, login *harnessLogin, _ func()) {
			if _, err := l.cancel(loginOwner, login.id); err != nil {
				t.Fatal(err)
			}
		}},
		"stopped at its limit": {"forks", func(_ *harnessLogins, login *harnessLogin, limit func()) {
			limit()
			loginEnded(t, login)
		}},
		"ended as the service stops": {"forks", func(l *harnessLogins, _ *harnessLogin, _ func()) { l.stop() }},
	} {
		t.Run(name, func(t *testing.T) {
			logins := standInLogins(t)
			var limit func()
			logins.after = func(_ time.Duration, f func()) {
				if limit == nil {
					limit = f
				}
			}
			login, child := loginForked(t, logins, c.harness, false)
			c.end(logins, login, limit)
			if login.group.Lock(); !login.collected {
				t.Error("the ended sign-in's group may still be signalled")
			}
			login.group.Unlock()
			if !processGone(login.pid) || !processGone(child) {
				t.Errorf("the command, PID %d, or its child, PID %d, is still there", login.pid, child)
				_ = syscall.Kill(child, syscall.SIGKILL)
			}
		})
	}
}

// TestAHarnessSignInAtItsLimitHasNoTextAtOnce: at the limit the sign-in's
// text is gone and it takes no line, at once and for good, however long its
// command takes to end and whatever it still prints.
func TestAHarnessSignInAtItsLimitHasNoTextAtOnce(t *testing.T) {
	logins := standInLogins(t)
	logins.grace = 300 * time.Millisecond
	var limit func()
	logins.after = func(_ time.Duration, f func()) {
		if limit == nil {
			limit = f
		}
	}
	login := loginStarted(t, logins, "stubborn", false)
	until(t, "the command prints its first line", func() bool { return strings.Contains(loginText(login), "STANDIN-DEVICE") })
	limit()
	// The command has been asked to end and has not: it prints again.
	if state, _ := login.standing(); state != awid.HarnessLoginStopped {
		t.Fatalf("at its limit, with its command still running, the sign-in is %s", state)
	}
	if text := loginText(login); text != "" {
		t.Fatalf("at its limit the sign-in still has text: %q", text)
	}
	_, err := logins.input(loginOwner, login.id, []byte("line"))
	loginRefused(t, err, awid.MachineActLoginEnded, "a line at the limit")
	_, err = logins.cancel(loginOwner, login.id)
	loginRefused(t, err, awid.MachineActLoginEnded, "a cancel at the limit")
	// While its command is still there, the harness takes no other sign-in.
	if !processGone(login.pid) {
		_, err = logins.start(t.Context(), loginOwner, "stubborn", "account", true)
		loginRefused(t, err, awid.MachineActLoginInProgress, "a sign-in while the stopped command still runs")
	}
	loginEnded(t, login)
	if text := loginText(login); text != "" {
		t.Fatalf("what the command printed after its limit was kept: %q", text)
	}
	if state, signedIn := login.standing(); state != awid.HarnessLoginStopped || signedIn == nil || *signedIn || !processGone(login.pid) {
		t.Fatalf("once ended, the stopped sign-in is %s, %v", state, signedIn)
	}
}

// TestAHarnessCommandThatEndsLeavesNothingRunning: a sign-in command that
// ends by itself while something it started goes on. What it started is
// ended with it, before the harness's status is asked, and a cancel or a
// line that arrives while the status is being asked is told that the
// sign-in has ended: no cancel is answered as done with a process of the
// sign-in still running.
func TestAHarnessCommandThatEndsLeavesNothingRunning(t *testing.T) {
	for name, harness := range map[string]string{"under a pseudo-terminal": "leaves", "under pipes": "leavespipes"} {
		t.Run(name, func(t *testing.T) { commandThatEndsLeavesNothingRunning(t, harness, false) })
		// The limit arrives while the machine is asking what came of it:
		// the text is gone then, and the sign-in keeps its own outcome.
		t.Run(name+", at its limit", func(t *testing.T) { commandThatEndsLeavesNothingRunning(t, harness, true) })
	}
}

func commandThatEndsLeavesNothingRunning(t *testing.T, harness string, atLimit bool) {
	logins := standInLogins(t)
	var limit func()
	logins.after = func(_ time.Duration, f func()) {
		if limit == nil {
			limit = f
		}
	}
	// Under pipes the child holds the command's output for the grace.
	logins.grace = 300 * time.Millisecond
	gate := filepath.Join(logins.home, ".standin-gate")
	if err := syscall.Mkfifo(gate, 0o600); err != nil {
		t.Fatal(err)
	}
	// Its status command waits at the gate, so the sign-in is started as
	// one that replaces: nothing asks the status first.
	login, child := loginForked(t, logins, harness, true)
	t.Cleanup(func() { _ = syscall.Kill(child, syscall.SIGKILL) })
	// The gate opens for writing once the status command waits at it: the
	// sign-in's command has ended and the machine is asking what came of it.
	opened := make(chan *os.File, 1)
	go func() {
		file, err := os.OpenFile(gate, os.O_WRONLY, 0)
		if err != nil {
			t.Error(err)
		}
		opened <- file
	}()
	var held *os.File
	select {
	case held = <-opened:
		defer held.Close()
	case <-time.After(loginTestLimit):
		t.Fatal("the status command did not reach its gate")
	}
	if !processGone(login.pid) {
		t.Fatalf("the command, PID %d, has not ended", login.pid)
	}
	if !processGone(child) {
		t.Errorf("what the command started, PID %d, still runs after the command ended", child)
	}
	_, err := logins.cancel(loginOwner, login.id)
	loginRefused(t, err, awid.MachineActLoginEnded, "a cancel after the command ended")
	_, err = logins.input(loginOwner, login.id, []byte("line"))
	loginRefused(t, err, awid.MachineActLoginEnded, "a line after the command ended")
	want := "STANDIN-DONE signed in"
	if atLimit {
		want = ""
		limit()
		if text := loginText(login); text != "" {
			t.Errorf("at its limit the sign-in whose command had ended still has text: %q", text)
		}
	}
	if _, err := held.WriteString("released\n"); err != nil {
		t.Fatal(err)
	}
	loginEnded(t, login)
	if state, _ := login.standing(); state != awid.HarnessLoginEndedOK || strings.TrimSpace(loginText(login)) != want {
		t.Fatalf("the sign-in whose command ended by itself is %s, %q", state, loginText(login))
	}
}

// TestNoProcessGroupIsSignalledOnceItsCommandIsCollected: a process group's
// id is this machine's only while the command that leads it has not been
// collected. From the moment the machine goes on to collect it, a signal
// for the sign-in reaches the command alone, by its handle, and no group.
func TestNoProcessGroupIsSignalledOnceItsCommandIsCollected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no process groups")
	}
	logins := standInLogins(t)
	said := filepath.Join(logins.home, ".standin-child")
	if err := syscall.Mkfifo(said, 0o600); err != nil {
		t.Fatal(err)
	}
	program, err := filepath.Abs(filepath.Join("testdata", "harness-standin", "standin.sh"))
	if err != nil {
		t.Fatal(err)
	}
	// A wrapper and its child in a group of their own, as a sign-in's are.
	command := logins.command(t.Context(), []string{program, "forks"})
	ownProcessGroup(command, false)
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(said)
	if err != nil {
		t.Fatal(err)
	}
	child, _ := strconv.Atoi(strings.TrimSpace(string(data)))
	if child <= 0 || processGone(child) {
		t.Fatalf("the wrapper's child is PID %d", child)
	}
	t.Cleanup(func() { _ = syscall.Kill(child, syscall.SIGKILL) })
	login := &harnessLogin{collected: true}
	if err := login.signal(command, syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	// The wrapper ends; its child, which a signal to the group would have
	// ended with it, has not been signalled.
	if err := exitSeen(command.Process.Pid); err != nil {
		t.Fatal(err)
	}
	if processGone(child) {
		t.Fatal("the group was signalled although its command was being collected")
	}
	// Seen to have ended and not yet collected, the group is still this
	// machine's: now the signal reaches the child.
	login.collected = false
	if err := login.signal(command, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = command.Wait()
	until(t, "the wrapper's child ends with its group", func() bool { return processGone(child) })
}
