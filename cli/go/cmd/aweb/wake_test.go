package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/internal/standinghome"
	"github.com/awebai/aw/internal/standingwake"
)

// The standing wake commands, run through the production binary
// (docs/vectors/standing-wake-delta-v1.json; B9 §2.7).

var (
	wakeBinOnce sync.Once
	wakeBin     string
	wakeBinErr  error
)

func awebBinary(t *testing.T) string {
	t.Helper()
	wakeBinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "aweb-wake-bin-")
		if err != nil {
			wakeBinErr = err
			return
		}
		wakeBin = filepath.Join(dir, "aweb.exe")
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(ctx, "go", "build", "-o", wakeBin, ".").CombinedOutput(); err != nil {
			wakeBinErr = err
			wakeBin = string(out)
		}
	})
	if wakeBinErr != nil {
		t.Fatalf("build aweb: %v\n%s", wakeBinErr, wakeBin)
	}
	return wakeBin
}

type wakeWorld struct {
	t        *testing.T
	home     string // the user's home: the default store lives under it
	frozen   string // aw's broker store, which must stay untouched
	instance string
}

func newWakeWorld(t *testing.T) *wakeWorld {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w := &wakeWorld{t: t, home: filepath.Join(root, "user"), frozen: filepath.Join(root, "frozen-store"), instance: filepath.Join(root, "instance")}
	for _, dir := range []string{w.home, w.instance} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return w
}

func (w *wakeWorld) standingHome(name string) string {
	w.t.Helper()
	root := filepath.Join(filepath.Dir(w.home), name)
	if err := standinghome.WriteMarker(root); err != nil {
		w.t.Fatalf("write standing marker: %v", err)
	}
	return root
}

func (w *wakeWorld) frozenHome(name string) string {
	w.t.Helper()
	root := filepath.Join(filepath.Dir(w.home), name)
	if err := os.MkdirAll(root, 0o700); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "identity.yaml"), []byte("did: did:key:z6Mk\n"), 0o600); err != nil {
		w.t.Fatal(err)
	}
	return root
}

func (w *wakeWorld) defaultStore() string {
	return filepath.Join(w.home, ".config", "aweb-standing", "wake")
}

type wakeResult struct {
	exit   int
	stdout string
	stderr string
}

func (w *wakeWorld) run(stdin string, args ...string) wakeResult {
	w.t.Helper()
	cmd := exec.Command(awebBinary(w.t), args...)
	cmd.Dir = w.instance
	cmd.Env = []string{
		"HOME=" + w.home,
		"PATH=" + os.Getenv("PATH"),
		// Inherited frozen selectors are never read.
		"AW_WAKE_STATE_DIR=" + w.frozen,
		"AWEB_IDENTITY_HOME=" + w.frozen,
		"AWID_REGISTRY_URL=http://127.0.0.1:1",
		"AWEB_URL=http://127.0.0.1:1",
	}
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	exit := 0
	if err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			w.t.Fatalf("run aweb %v: %v", args, err)
		}
		exit = exitErr.ExitCode()
	}
	return wakeResult{exit: exit, stdout: stdout.String(), stderr: stderr.String()}
}

// wantRefused checks exit 2 with one envelope carrying code on stdout.
func wantRefused(t *testing.T, r wakeResult, code string) {
	t.Helper()
	if r.exit != 2 {
		t.Fatalf("exit %d, want 2; stdout=%q stderr=%q", r.exit, r.stdout, r.stderr)
	}
	var envelope struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	dec := json.NewDecoder(strings.NewReader(r.stdout))
	if err := dec.Decode(&envelope); err != nil {
		t.Fatalf("stdout is not one error envelope: %v: %q", err, r.stdout)
	}
	if dec.More() {
		t.Fatalf("stdout holds more than one document: %q", r.stdout)
	}
	if envelope.Error.Code != code || envelope.Error.Message == "" {
		t.Fatalf("envelope %+v, want code %s with a message", envelope.Error, code)
	}
}

func (w *wakeWorld) wantNoStore() {
	w.t.Helper()
	if _, err := os.Stat(w.defaultStore()); !os.IsNotExist(err) {
		w.t.Fatalf("a store was created: %v", err)
	}
	w.wantFrozenUntouched()
}

func (w *wakeWorld) wantFrozenUntouched() {
	w.t.Helper()
	if _, err := os.Stat(w.frozen); !os.IsNotExist(err) {
		w.t.Fatalf("the frozen store %s was touched: %v", w.frozen, err)
	}
}

func (w *wakeWorld) wantRegistered(home string) {
	w.t.Helper()
	exists, err := standingwake.Open(w.defaultStore())
	if err != nil || !exists {
		w.t.Fatalf("no standing store: exists=%v err=%v", exists, err)
	}
	entries, err := os.ReadDir(filepath.Join(w.defaultStore(), "registry.d"))
	if err != nil || len(entries) != 1 {
		w.t.Fatalf("registry.d holds %d entries (%v), want 1 for %s", len(entries), err, home)
	}
	w.wantFrozenUntouched()
}

func TestWakeRegisterTheExternalSessionPrimaryInTheStandingStore(t *testing.T) {
	w := newWakeWorld(t)
	id := w.standingHome("seat")
	// The verified external-session primary with no team claim: aw's legacy
	// form, whose receive binding gets controls.
	r := w.run("", "wake", "register", "--home", w.instance, "--identity-home", id, "--delivery", "session")
	if r.exit != 0 || r.stdout != "" {
		t.Fatalf("register: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
	}
	w.wantRegistered(w.instance)
}

func TestWakeRegisterDocumentFormWithoutATeamClaim(t *testing.T) {
	w := newWakeWorld(t)
	id := w.standingHome("seat")
	doc := `{"home":"` + w.instance + `","delivery":"session","identity_home":"` + id + `"}`
	r := w.run(doc, "wake", "register", "--registration-json", "-")
	if r.exit != 0 {
		t.Fatalf("register: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
	}
	w.wantRegistered(w.instance)
}

func TestWakeRegisterRefusesAFrozenIdentityHomeInEveryField(t *testing.T) {
	for _, field := range []string{"--identity-home", "--primary-identity-home", "identity_home", "primary_identity_home", "receive_identities", "--receive-identity-json"} {
		t.Run(field, func(t *testing.T) {
			w := newWakeWorld(t)
			standing := w.standingHome("seat")
			frozen := w.frozenHome("frozen-seat")
			var r wakeResult
			switch field {
			case "--identity-home":
				r = w.run("", "wake", "register", "--home", w.instance, "--identity-home", frozen, "--delivery", "session")
			case "--primary-identity-home":
				r = w.run("", "wake", "register", "--home", w.instance, "--runtime-delivery", "native-channel", "--primary-identity-home", frozen)
			case "--receive-identity-json":
				r = w.run("", "wake", "register", "--home", w.instance, "--runtime-delivery", "native-channel", "--primary-identity-home", standing,
					"--receive-identity-json", `{"identity_home":"`+frozen+`"}`)
			case "identity_home":
				r = w.run(`{"home":"`+w.instance+`","delivery":"session","identity_home":"`+frozen+`"}`, "wake", "register", "--registration-json", "-")
			case "primary_identity_home":
				r = w.run(`{"home":"`+w.instance+`","runtime_delivery":"native-channel","primary_identity_home":"`+frozen+`"}`, "wake", "register", "--registration-json", "-")
			case "receive_identities":
				r = w.run(`{"home":"`+w.instance+`","runtime_delivery":"native-channel","primary_identity_home":"`+standing+`","receive_identities":[{"identity_home":"`+frozen+`"}]}`, "wake", "register", "--registration-json", "-")
			}
			wantRefused(t, r, "identity_home_not_standing")
			w.wantNoStore()
		})
	}
}

func TestWakeRegisterResolvesTheUnmodifiedFieldValue(t *testing.T) {
	w := newWakeWorld(t)
	id := w.standingHome("seat")
	// aw trims the value; the standing resolver sees it as given, so the
	// trailing space names another, non-standing path.
	r := w.run("", "wake", "register", "--home", w.instance, "--identity-home", id+" ", "--delivery", "session")
	wantRefused(t, r, "identity_home_not_standing")
	w.wantNoStore()
}

func TestWakeRegisterRefusesPresenceIdentitiesWhateverTheirValue(t *testing.T) {
	for _, value := range []string{`[]`, `null`, `[{"identity_home":"/x"}]`} {
		t.Run(value, func(t *testing.T) {
			w := newWakeWorld(t)
			id := w.standingHome("seat")
			doc := `{"home":"` + w.instance + `","delivery":"session","identity_home":"` + id + `","presence_identities":` + value + `}`
			wantRefused(t, w.run(doc, "wake", "register", "--registration-json", "-"), "error")
			w.wantNoStore()
		})
	}
}

func TestWakeRegisterRefusesAnUnbackedTeamClaim(t *testing.T) {
	w := newWakeWorld(t)
	primary := w.standingHome("primary")
	seat := w.standingHome("seat")
	doc := `{"home":"` + w.instance + `","runtime_delivery":"external-session","delivery":"session","receive_identities":[{"identity_home":"` + seat + `","team_id":"aweb:awebai.org","controls":true}],"identity_home":"` + primary + `"}`
	wantRefused(t, w.run(doc, "wake", "register", "--registration-json", "-"), "wake_binding_unverified")
	w.wantNoStore()
	r := w.run("", "wake", "register", "--home", w.instance, "--runtime-delivery", "native-channel", "--primary-identity-home", primary,
		"--receive-identity-json", `{"identity_home":"`+seat+`","team_id":"aweb:awebai.org"}`)
	wantRefused(t, r, "wake_binding_unverified")
	w.wantNoStore()
}

func TestWakeRegisterRefusesControlsOnANativeRuntimesDisjointBinding(t *testing.T) {
	w := newWakeWorld(t)
	primary := w.standingHome("primary")
	seat := w.standingHome("seat")
	doc := `{"home":"` + w.instance + `","runtime_delivery":"native-channel","primary_identity_home":"` + primary + `","receive_identities":[{"identity_home":"` + seat + `","controls":true}]}`
	r := w.run(doc, "wake", "register", "--registration-json", "-")
	if r.exit == 0 {
		t.Fatalf("a native runtime's disjoint binding took controls: stdout %q", r.stdout)
	}
	w.wantNoStore()
}

func TestWakeRefusesAStateDirNamingTheFrozenStore(t *testing.T) {
	w := newWakeWorld(t)
	id := w.standingHome("seat")
	frozenDefault := filepath.Join(w.home, ".config", "aw", "wake")
	r := w.run("", "wake", "register", "--state-dir", frozenDefault, "--home", w.instance, "--identity-home", id, "--delivery", "session")
	wantRefused(t, r, "wake_store_not_standing")
	if _, err := os.Stat(frozenDefault); !os.IsNotExist(err) {
		t.Fatalf("the frozen default store was created: %v", err)
	}
}

func TestWakeCommandsOtherThanRegisterNeverCreateAStore(t *testing.T) {
	w := newWakeWorld(t)
	if r := w.run("", "wake", "deregister", "--home", w.instance); r.exit != 0 {
		t.Fatalf("deregister of an unregistered home: exit %d stdout %q", r.exit, r.stdout)
	}
	for _, verb := range []string{"pause", "resume"} {
		if r := w.run("", "wake", verb, "--home", w.instance); r.exit != 1 {
			t.Fatalf("%s without a store: exit %d stdout %q", verb, r.exit, r.stdout)
		}
	}
	w.wantNoStore()
}

func TestWakePauseResumeAndDeregisterARegisteredHome(t *testing.T) {
	w := newWakeWorld(t)
	id := w.standingHome("seat")
	if r := w.run("", "wake", "register", "--home", w.instance, "--identity-home", id, "--delivery", "session"); r.exit != 0 {
		t.Fatalf("register: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
	}
	for _, verb := range []string{"pause", "resume", "deregister"} {
		if r := w.run("", "wake", verb, "--home", w.instance); r.exit != 0 {
			t.Fatalf("%s: exit %d stdout %q stderr %q", verb, r.exit, r.stdout, r.stderr)
		}
	}
	entries, err := os.ReadDir(filepath.Join(w.defaultStore(), "registry.d"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("deregister left %d registrations (%v)", len(entries), err)
	}
	w.wantFrozenUntouched()
}
