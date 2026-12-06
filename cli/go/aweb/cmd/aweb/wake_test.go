package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/standingwake"
	"github.com/awebai/aw/aweb/internal/wake"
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

// verifiedHome is a standing home with a completed identity: aw's
// identity.yaml, as create writes it.
func (w *wakeWorld) verifiedHome(name string) string {
	w.t.Helper()
	root := w.standingHome(name)
	writeIdentity(w.t, root, awconfig.WorktreeIdentity{DID: "did:key:z6MkverifiedHome" + strings.ReplaceAll(name, "-", "")})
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

// runJSON selects the machine interface for the broker's typed-code checks
// (aweb-cli.md §1.2). run also serves wake_status_test.go's human calls.
func (w *wakeWorld) runJSON(stdin string, args ...string) wakeResult {
	w.t.Helper()
	return w.run(stdin, append([]string{"--json"}, args...)...)
}

func (w *wakeWorld) run(stdin string, args ...string) wakeResult {
	w.t.Helper()
	return w.runBinary(awebBinary(w.t), nil, stdin, args...)
}

// runBinary runs bin as run runs the package's binary, with env added. A
// call that does not finish within a minute, such as a broker that started
// when it should have refused, is killed and fails.
func (w *wakeWorld) runBinary(bin string, env []string, stdin string, args ...string) wakeResult {
	w.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = w.instance
	cmd.Env = append([]string{
		"HOME=" + w.home,
		"PATH=" + os.Getenv("PATH"),
		// Inherited frozen selectors are never read.
		"AW_WAKE_STATE_DIR=" + w.frozen,
		"AWEB_IDENTITY_HOME=" + w.frozen,
		"AWID_REGISTRY_URL=http://127.0.0.1:1",
		"AWEB_URL=http://127.0.0.1:1",
	}, env...)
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

func TestWakeRegisterRefusesAFrozenIdentityHomeInEveryField(t *testing.T) {
	for _, field := range []string{"--identity-home", "--primary-identity-home", "identity_home", "primary_identity_home", "receive_identities", "--receive-identity-json"} {
		t.Run(field, func(t *testing.T) {
			w := newWakeWorld(t)
			standing := w.standingHome("seat")
			frozen := w.frozenHome("frozen-seat")
			var r wakeResult
			switch field {
			case "--identity-home":
				r = w.runJSON("", "wake", "register", "--home", w.instance, "--identity-home", frozen, "--delivery", "session")
			case "--primary-identity-home":
				r = w.runJSON("", "wake", "register", "--home", w.instance, "--runtime-delivery", "native-channel", "--primary-identity-home", frozen)
			case "--receive-identity-json":
				r = w.runJSON("", "wake", "register", "--home", w.instance, "--runtime-delivery", "native-channel", "--primary-identity-home", standing,
					"--receive-identity-json", `{"identity_home":"`+frozen+`"}`)
			case "identity_home":
				r = w.runJSON(`{"home":"`+w.instance+`","delivery":"session","identity_home":"`+frozen+`"}`, "wake", "register", "--registration-json", "-")
			case "primary_identity_home":
				r = w.runJSON(`{"home":"`+w.instance+`","runtime_delivery":"native-channel","primary_identity_home":"`+frozen+`"}`, "wake", "register", "--registration-json", "-")
			case "receive_identities":
				r = w.runJSON(`{"home":"`+w.instance+`","runtime_delivery":"native-channel","primary_identity_home":"`+standing+`","receive_identities":[{"identity_home":"`+frozen+`"}]}`, "wake", "register", "--registration-json", "-")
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
	r := w.runJSON("", "wake", "register", "--home", w.instance, "--identity-home", id+" ", "--delivery", "session")
	wantRefused(t, r, "error")
	w.wantNoStore()
}

func TestWakeRegisterRefusesPresenceIdentitiesWhateverTheirValue(t *testing.T) {
	for _, value := range []string{`[]`, `null`, `[{"identity_home":"/x"}]`} {
		t.Run(value, func(t *testing.T) {
			w := newWakeWorld(t)
			id := w.standingHome("seat")
			doc := `{"home":"` + w.instance + `","delivery":"session","identity_home":"` + id + `","presence_identities":` + value + `}`
			wantRefused(t, w.runJSON(doc, "wake", "register", "--registration-json", "-"), "wake_registration_unsupported")
			w.wantNoStore()
		})
	}
}

// A standing home whose marker is all it holds is also an unfinished create:
// with no identity record, no binding of it is verified. A linked record makes
// the home linked, which the resolver refuses first.
func TestWakeRegisterRefusesAHomeWithoutAVerifiedIdentityRecord(t *testing.T) {
	w := newWakeWorld(t)
	id := w.standingHome("seat")
	r := w.runJSON("", "wake", "register", "--home", w.instance, "--identity-home", id, "--delivery", "session")
	wantRefused(t, r, "wake_binding_unverified")
	w.wantNoStore()
	doc := `{"home":"` + w.instance + `","delivery":"session","identity_home":"` + id + `"}`
	wantRefused(t, w.runJSON(doc, "wake", "register", "--registration-json", "-"), "wake_binding_unverified")
	w.wantNoStore()

	linked := w.standingHome("linked-seat")
	elsewhere := filepath.Join(w.verifiedHome("elsewhere"), "identity.yaml")
	if err := os.Symlink(elsewhere, filepath.Join(linked, "identity.yaml")); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, w.runJSON("", "wake", "register", "--home", w.instance, "--identity-home", linked, "--delivery", "session"), "identity_home_not_standing")
	w.wantNoStore()
}

// The positive witness: a verified external-session primary with controls
// and no team claim is saved, then status, pause, resume and deregister work
// on it end to end.
func TestWakeRegisterSavesAVerifiedHomeWithoutATeamClaim(t *testing.T) {
	w := newWakeWorld(t)
	primary := w.verifiedHome("primary")
	seat := w.verifiedHome("seat")
	doc := `{"home":"` + w.instance + `","runtime_delivery":"external-session","delivery":"session","identity_home":"` + primary + `","receive_identities":[{"identity_home":"` + seat + `","controls":true}]}`
	if r := w.run(doc, "wake", "register", "--registration-json", "-"); r.exit != 0 || r.stdout != "" {
		t.Fatalf("register: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
	}
	w.wantRegistered(w.instance)
	r := w.runJSON("", "wake", "status", "--home", w.instance)
	if r.exit != 0 || !strings.Contains(r.stdout, `"code":"daemon_not_running"`) {
		t.Fatalf("status of the saved home: exit %d stdout %q", r.exit, r.stdout)
	}
	for _, verb := range []string{"pause", "resume", "deregister"} {
		if r := w.run("", "wake", verb, "--home", w.instance); r.exit != 0 || r.stdout != "" {
			t.Fatalf("%s: exit %d stdout %q stderr %q", verb, r.exit, r.stdout, r.stderr)
		}
	}
	if entries, err := os.ReadDir(filepath.Join(w.defaultStore(), "registry.d")); err != nil || len(entries) != 0 {
		t.Fatalf("deregister left %d registrations (%v)", len(entries), err)
	}

	// The single-identity flag form saves too.
	if r := w.run("", "wake", "register", "--home", w.instance, "--identity-home", seat, "--delivery", "session"); r.exit != 0 {
		t.Fatalf("flag register: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
	}
	w.wantRegistered(w.instance)
}

// A native primary owns delivery, so a receive binding beside it cannot also
// claim runtime controls: refused by the released structural rules.
func TestWakeRegisterNativeControlsClaimIsRefusedWithoutEffect(t *testing.T) {
	w := newWakeWorld(t)
	primary := w.verifiedHome("primary")
	seat := w.verifiedHome("seat")
	doc := `{"home":"` + w.instance + `","runtime_delivery":"native-channel","primary_identity_home":"` + primary + `","receive_identities":[{"identity_home":"` + seat + `","controls":true}]}`
	wantRefused(t, w.runJSON(doc, "wake", "register", "--registration-json", "-"), "error")
	w.wantNoStore()
}

// memberOf writes aw's team state and certificate for team into a standing
// home, as team admission writes them.
func (w *wakeWorld) memberOf(home, team string, withCertificate bool) {
	w.t.Helper()
	named := awconfig.TeamCertificateRelativePath(team)
	written := ""
	if withCertificate {
		written = named
	}
	w.memberWithCertificate(home, team, named, written)
}

// memberWithCertificate writes a membership of team whose teams.yaml names
// the certificate at named, and writes the certificate at written ("" for
// none), both relative to the home.
func (w *wakeWorld) memberWithCertificate(home, team, named, written string) {
	w.t.Helper()
	_, teamKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		w.t.Fatal(err)
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home, "identity.yaml"))
	if err != nil {
		w.t.Fatal(err)
	}
	if written != "" {
		cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{Team: team, MemberDIDKey: identity.DID, Alias: "seat", IdentityScope: awid.IdentityModeLocal})
		if err != nil {
			w.t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(home, written)), 0o700); err != nil {
			w.t.Fatal(err)
		}
		if err := awid.SaveTeamCertificate(filepath.Join(home, written), cert); err != nil {
			w.t.Fatal(err)
		}
	}
	state := &awconfig.TeamState{ActiveTeam: team, Memberships: []awconfig.TeamMembership{{TeamID: team, Alias: "seat", CertPath: named}}}
	if err := awconfig.SaveTeamStateToIdentityHome(home, state); err != nil {
		w.t.Fatal(err)
	}
}

// A binding's team, claimed or taken from the home's teams.yaml, is confirmed
// with aw's own team-certificate check: the membership in teams.yaml and its
// certificate in team-certs/.
func TestWakeRegisterConfirmsABindingsTeamWithAwsCertificateCheck(t *testing.T) {
	const team = "backend:acme.example"
	t.Run("derived team with its certificate", func(t *testing.T) {
		w := newWakeWorld(t)
		seat := w.verifiedHome("seat")
		w.memberOf(seat, team, true)
		if r := w.run("", "wake", "register", "--home", w.instance, "--identity-home", seat, "--delivery", "session"); r.exit != 0 {
			t.Fatalf("register: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
		}
		w.wantRegistered(w.instance)
	})
	t.Run("claimed team with its certificate", func(t *testing.T) {
		w := newWakeWorld(t)
		primary, seat := w.verifiedHome("primary"), w.verifiedHome("seat")
		w.memberOf(seat, team, true)
		doc := `{"home":"` + w.instance + `","runtime_delivery":"external-session","delivery":"session","identity_home":"` + primary + `","receive_identities":[{"identity_home":"` + seat + `","team_id":"` + team + `","controls":true}]}`
		if r := w.run(doc, "wake", "register", "--registration-json", "-"); r.exit != 0 {
			t.Fatalf("register: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
		}
		w.wantRegistered(w.instance)
	})
	t.Run("membership without its certificate", func(t *testing.T) {
		w := newWakeWorld(t)
		seat := w.verifiedHome("seat")
		w.memberOf(seat, team, false)
		wantRefused(t, w.runJSON("", "wake", "register", "--home", w.instance, "--identity-home", seat, "--delivery", "session"), "wake_binding_unverified")
		w.wantNoStore()
	})
	t.Run("claimed team the home is not a member of", func(t *testing.T) {
		w := newWakeWorld(t)
		primary, seat := w.verifiedHome("primary"), w.verifiedHome("seat")
		w.memberOf(seat, team, true)
		doc := `{"home":"` + w.instance + `","runtime_delivery":"external-session","delivery":"session","identity_home":"` + primary + `","receive_identities":[{"identity_home":"` + seat + `","team_id":"other:acme.example","controls":true}]}`
		wantRefused(t, w.runJSON(doc, "wake", "register", "--registration-json", "-"), "wake_binding_unverified")
		w.wantNoStore()
	})
	t.Run("the certificate the membership names, under another file name", func(t *testing.T) {
		w := newWakeWorld(t)
		seat := w.verifiedHome("seat")
		w.memberWithCertificate(seat, team, "team-certs/selected.pem", "team-certs/selected.pem")
		if r := w.run("", "wake", "register", "--home", w.instance, "--identity-home", seat, "--delivery", "session"); r.exit != 0 {
			t.Fatalf("register: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
		}
	})
	t.Run("the named certificate is missing beside a derived file name", func(t *testing.T) {
		w := newWakeWorld(t)
		seat := w.verifiedHome("seat")
		w.memberWithCertificate(seat, team, "team-certs/selected.pem", awconfig.TeamCertificateRelativePath(team))
		wantRefused(t, w.runJSON("", "wake", "register", "--home", w.instance, "--identity-home", seat, "--delivery", "session"), "wake_binding_unverified")
		w.wantNoStore()
	})
	t.Run("the checked team is the team the broker is sent", func(t *testing.T) {
		w := newWakeWorld(t)
		seat := w.verifiedHome("seat")
		w.memberOf(seat, team, true)
		if err := standingwake.Initialize(w.defaultStore()); err != nil {
			t.Fatal(err)
		}
		requests := make(chan wake.ControlRequest, 1)
		listener := w.listenControl()
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			var req wake.ControlRequest
			if err := json.NewDecoder(conn).Decode(&req); err == nil {
				requests <- req
			}
			data, _ := json.Marshal(wake.ControlResponse{OK: true})
			_, _ = conn.Write(append(data, '\n'))
		}()
		if r := w.run("", "wake", "register", "--home", w.instance, "--identity-home", seat, "--delivery", "session"); r.exit != 0 {
			t.Fatalf("register: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
		}
		req := <-requests
		if req.Registration == nil || len(req.Registration.ReceiveIdentities) != 1 || req.Registration.ReceiveIdentities[0].TeamID != team {
			t.Fatalf("the broker was not sent the checked team: %+v", req.Registration)
		}
	})
	t.Run("a grant home is not standing", func(t *testing.T) {
		w := newWakeWorld(t)
		granted := w.verifiedHome("granted-seat")
		if err := os.WriteFile(filepath.Join(granted, "grant.yaml"), []byte("team_id: aweb:awebai.org\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		wantRefused(t, w.runJSON("", "wake", "register", "--home", w.instance, "--identity-home", granted, "--delivery", "session"), "identity_home_not_standing")
		w.wantNoStore()
	})
}

// A fresh store is never published while the control socket it would use is
// a link: the refusal leaves the destination absent.
func TestWakeRegisterFencesTheSocketBeforeAFreshStoreIsPublished(t *testing.T) {
	w := newWakeWorld(t)
	seat := w.verifiedHome("seat")
	long := filepath.Join(w.home, strings.Repeat("s", 60), strings.Repeat("t", 60), "wake")
	socket := wakeSocketPath(long)
	if filepath.Dir(socket) == long {
		t.Fatalf("fixture: socket %s was not shortened", socket)
	}
	if err := os.MkdirAll(filepath.Dir(socket), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(w.frozen, "control.sock"), socket); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(socket) })
	wantRefused(t, w.runJSON("", "wake", "register", "--state-dir", long, "--home", w.instance, "--identity-home", seat, "--delivery", "session"), "wake_store_not_standing")
	if _, err := os.Lstat(long); !os.IsNotExist(err) {
		t.Fatalf("a store was published at %s: %v", long, err)
	}
}

func TestWakeRegisterRefusesAnAlternateCaseOrRepeatedKey(t *testing.T) {
	w := newWakeWorld(t)
	frozen := w.frozenHome("frozen-seat")
	for name, doc := range map[string]string{
		"alternate-case identity_home": `{"home":"` + w.instance + `","delivery":"session","Identity_Home":"` + frozen + `"}`,
		"alternate-case presence":      `{"home":"` + w.instance + `","delivery":"session","Presence_Identities":[]}`,
		"repeated identity_home":       `{"home":"` + w.instance + `","delivery":"session","identity_home":"` + frozen + `","identity_home":"` + frozen + `"}`,
		"alternate-case receive key":   `{"home":"` + w.instance + `","runtime_delivery":"native-channel","primary_identity_home":"` + w.standingHome("primary") + `","receive_identities":[{"Identity_Home":"` + frozen + `"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			wantRefused(t, w.runJSON(doc, "wake", "register", "--registration-json", "-"), "error")
			w.wantNoStore()
		})
	}
	// The supported spelling reaches the identity-home check.
	doc := `{"home":"` + w.instance + `","delivery":"session","identity_home":"` + frozen + `"}`
	wantRefused(t, w.runJSON(doc, "wake", "register", "--registration-json", "-"), "identity_home_not_standing")
	w.wantNoStore()
}

func TestWakeRegisterRefusesAPaddedPathBeforeItsNeighbour(t *testing.T) {
	w := newWakeWorld(t)
	// A standing directory whose name really ends in a space, beside one
	// without: aw would trim the first to the second.
	padded := w.standingHome("seat ")
	w.standingHome("seat")
	r := w.runJSON("", "wake", "register", "--home", w.instance, "--identity-home", padded, "--delivery", "session")
	wantRefused(t, r, "error")
	w.wantNoStore()
	r = w.runJSON("", "wake", "register", "--home", w.instance+" ", "--identity-home", padded, "--delivery", "session")
	wantRefused(t, r, "error")
	r = w.runJSON("", "wake", "register", "--state-dir", w.defaultStore()+" ", "--home", w.instance, "--identity-home", padded, "--delivery", "session")
	wantRefused(t, r, "error")
	w.wantNoStore()
}

func TestWakeRefusesAStateDirNamingTheFrozenStore(t *testing.T) {
	w := newWakeWorld(t)
	if err := os.MkdirAll(filepath.Join(w.home, ".config", "aw"), 0o700); err != nil {
		t.Fatal(err)
	}
	// The lower-case and a case-equivalent spelling of the missing frozen
	// default; on a case-insensitive volume both name the same directory.
	for _, spelling := range []string{
		filepath.Join(w.home, ".config", "aw", "wake"),
		filepath.Join(w.home, ".config", "AW", "wake"),
	} {
		wantRefused(t, w.runJSON("", "wake", "deregister", "--state-dir", spelling, "--home", w.instance), "wake_store_not_standing")
		wantRefused(t, w.runJSON("", "wake", "pause", "--state-dir", spelling, "--home", w.instance), "wake_store_not_standing")
	}
	if entries, _ := os.ReadDir(filepath.Join(w.home, ".config", "aw")); len(entries) != 0 {
		t.Fatalf("the frozen default was created: %v", entries)
	}
}

func TestWakeRefusesAMarkedStoreWithALinkIntoTheFrozenStore(t *testing.T) {
	w := newWakeWorld(t)
	if err := standingwake.Initialize(w.defaultStore()); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(w.frozen, "registry.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(w.frozen, "registry.d"), filepath.Join(w.defaultStore(), "registry.d")); err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"deregister", "pause", "resume", "status"} {
		wantRefused(t, w.runJSON("", "wake", verb, "--home", w.instance), "wake_store_not_standing")
	}
	if entries, _ := os.ReadDir(filepath.Join(w.frozen, "registry.d")); len(entries) != 0 {
		t.Fatalf("a registration reached the frozen store: %v", entries)
	}
}

func TestWakeCommandsOtherThanRegisterNeverCreateAStore(t *testing.T) {
	w := newWakeWorld(t)
	if r := w.run("", "wake", "deregister", "--home", w.instance); r.exit != 0 || r.stdout != "" {
		t.Fatalf("deregister of an unregistered home: exit %d stdout %q", r.exit, r.stdout)
	}
	for _, verb := range []string{"pause", "resume"} {
		wantRefused(t, w.runJSON("", "wake", verb, "--home", w.instance), "error")
	}
	// Invalid argv refuses even when there is no store to act on.
	for _, verb := range []string{"deregister", "pause", "resume"} {
		wantRefused(t, w.runJSON("", "wake", verb, "--home", "relative/instance"), "error")
		wantRefused(t, w.runJSON("", "wake", verb), "error")
		wantRefused(t, w.runJSON("", "wake", verb, "--home", w.instance, "--no-such-flag"), "error")
		wantRefused(t, w.runJSON("", "wake", verb, "--home", w.instance, "extra"), "error")
	}
	w.wantNoStore()
}

// seedRegistration stores a registration through the shared wake operations,
// as a verified register will once create's identity reader exists.
func (w *wakeWorld) seedRegistration(identityHome string) {
	w.t.Helper()
	if err := standingwake.Initialize(w.defaultStore()); err != nil {
		w.t.Fatal(err)
	}
	store, err := wake.NewStore(w.defaultStore())
	if err != nil {
		w.t.Fatal(err)
	}
	reg := wake.Registration{Home: w.instance, IdentityHome: identityHome, Delivery: "session", RegisteredAt: time.Now().UTC()}
	if err := wake.RegisterInStore(store, reg); err != nil {
		w.t.Fatal(err)
	}
}

func TestWakePauseResumeAndDeregisterARegisteredHome(t *testing.T) {
	w := newWakeWorld(t)
	w.seedRegistration(w.verifiedHome("seat"))
	for _, verb := range []string{"pause", "resume", "deregister"} {
		if r := w.run("", "wake", verb, "--home", w.instance); r.exit != 0 || r.stdout != "" {
			t.Fatalf("%s: exit %d stdout %q stderr %q", verb, r.exit, r.stdout, r.stderr)
		}
	}
	entries, err := os.ReadDir(filepath.Join(w.defaultStore(), "registry.d"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("deregister left %d registrations (%v)", len(entries), err)
	}
	w.wantFrozenUntouched()
}

// Successful wake controls are exit-only in either output mode, including
// repeated registration and removal of a missing registration.
func TestWakeExitOnlyCommandsInBothModes(t *testing.T) {
	for _, mode := range []string{"human", "json"} {
		t.Run(mode, func(t *testing.T) {
			w := newWakeWorld(t)
			seat := w.verifiedHome("seat")
			run := w.run
			if mode == "json" {
				run = w.runJSON
			}
			if r := run("", "wake", "deregister", "--home", w.instance); r.exit != 0 || r.stdout != "" {
				t.Fatalf("missing registration: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
			}
			w.wantNoStore()
			for range 2 {
				if r := run("", "wake", "register", "--home", w.instance, "--identity-home", seat, "--delivery", "session"); r.exit != 0 || r.stdout != "" {
					t.Fatalf("register: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
				}
				w.wantRegistered(w.instance)
			}
			for _, verb := range []string{"pause", "resume", "deregister"} {
				for range 2 {
					if r := run("", "wake", verb, "--home", w.instance); r.exit != 0 || r.stdout != "" {
						t.Fatalf("%s: exit %d stdout %q stderr %q", verb, r.exit, r.stdout, r.stderr)
					}
				}
			}
			w.wantFrozenUntouched()
		})
	}
}

// wantOnlyMarker checks that a refusal left a marker-only store unchanged,
// apart from the entries the fixture planted.
func wantOnlyMarker(t *testing.T, store string, planted ...string) {
	t.Helper()
	entries, err := os.ReadDir(store)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		if entry.Name() != standingwake.MarkerFile && !slices.Contains(planted, entry.Name()) {
			names = append(names, entry.Name())
		}
	}
	if len(names) != 0 {
		t.Fatalf("the refused store was written: %v", names)
	}
}

func TestWakeFencesTheSocketBeforeTheStoreIsOpened(t *testing.T) {
	w := newWakeWorld(t)
	if err := standingwake.Initialize(w.defaultStore()); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(w.frozen, "control.sock"), filepath.Join(w.defaultStore(), "control.sock")); err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"deregister", "pause", "resume", "status"} {
		wantRefused(t, w.runJSON("", "wake", verb, "--home", w.instance), "wake_store_not_standing")
	}
	wantOnlyMarker(t, w.defaultStore(), "control.sock")
}

func TestWakeFencesAShortenedSocketBeforeTheStoreIsOpened(t *testing.T) {
	w := newWakeWorld(t)
	// A store path long enough that its socket is shortened outside it.
	long := filepath.Join(w.home, strings.Repeat("s", 60), strings.Repeat("t", 60), "wake")
	if err := standingwake.Initialize(long); err != nil {
		t.Fatal(err)
	}
	socket := wakeSocketPath(long)
	if filepath.Dir(socket) == long {
		t.Fatalf("fixture: socket %s was not shortened", socket)
	}
	if err := os.MkdirAll(filepath.Dir(socket), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(w.frozen, "control.sock"), socket); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(socket) })
	wantRefused(t, w.runJSON("", "wake", "pause", "--state-dir", long, "--home", w.instance), "wake_store_not_standing")
	wantOnlyMarker(t, long)
}

// A state file hard-linked to another store's file is the same file by
// filesystem identity, so it is refused before anything reads it; a distinct
// file with the same content is the control and pauses.
func TestWakeRefusesAStateFileSharedWithAnotherStore(t *testing.T) {
	w := newWakeWorld(t)
	w.seedRegistration(w.verifiedHome("seat"))
	if r := w.run("", "wake", "pause", "--home", w.instance); r.exit != 0 {
		t.Fatalf("control pause: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
	}
	instance := filepath.Join(w.defaultStore(), "instances.d", wake.HomeKey(w.instance)+".json")
	data, err := os.ReadFile(instance)
	if err != nil {
		t.Fatal(err)
	}
	frozen := filepath.Join(w.frozen, "instances.d", filepath.Base(instance))
	if err := os.MkdirAll(filepath.Dir(frozen), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(frozen, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(instance); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(frozen, instance); err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"deregister", "pause", "resume", "status"} {
		wantRefused(t, w.runJSON("", "wake", verb, "--home", w.instance), "wake_store_not_standing")
	}
	after, err := os.ReadFile(frozen)
	if err != nil || !bytes.Equal(after, data) {
		t.Fatalf("the frozen file changed (%v)", err)
	}
	frozenInfo, _ := os.Stat(frozen)
	instanceInfo, err := os.Stat(instance)
	if err != nil || !os.SameFile(frozenInfo, instanceInfo) {
		t.Fatalf("the shared state file was replaced (%v)", err)
	}
}
