package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/standinghome"
)

// pluginRefusal reads aweb's JSON refusal: its code and, for a server's
// refusal, the HTTP status and the server's reason.
type pluginRefusal struct {
	Error struct {
		Code       string `json:"code"`
		HTTPStatus int    `json:"http_status"`
		Reason     string `json:"reason"`
		Message    string `json:"message"`
	} `json:"error"`
}

// runPluginOffline runs the built aweb from home against a counting stand-in
// for every service locator, and fails the test if the command made any
// request: each case here is refused before the network.
func runPluginOffline(t *testing.T, home string, args ...string) pluginRefusal {
	t.Helper()
	var requests atomic.Int64
	services := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		http.Error(w, "no service in this test", http.StatusServiceUnavailable)
	}))
	t.Cleanup(services.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	run := runAweb(t, ctx, awebBinary(t), filepath.Dir(home), services.URL, nil,
		append([]string{"--json", "--identity-home", home}, args...)...)
	if n := requests.Load(); n != 0 {
		t.Fatalf("%v made %d service request(s)", args, n)
	}
	if run.exit == 0 {
		t.Fatalf("%v succeeded\nstdout: %s\nstderr: %s", args, run.stdout, run.stderr)
	}
	var refused pluginRefusal
	_ = json.Unmarshal(run.stdout, &refused)
	return refused
}

func TestRemoveAndUninstallRefuseFromAGrantSeat(t *testing.T) {
	seat := standingTestHome(t)
	for name, body := range map[string]string{standinghome.GrantFile: "version: 1\n", standinghome.GrantSigningKeyFile: "session key"} {
		if err := os.WriteFile(filepath.Join(seat, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"plugin", "remove", "fixture"}, {"plugin", "uninstall", "fixture"}} {
		if got := runPluginOffline(t, seat, args...); got.Error.Code != "app_management_denied" {
			t.Fatalf("%v from a grant seat: code %q, want app_management_denied", args, got.Error.Code)
		}
	}
}

func TestUninstallRefusesAZeroGenerationAndAnInvalidAppID(t *testing.T) {
	home := standingTestHome(t)
	// Both are aw's usage errors, named at the start of the message.
	if got := runPluginOffline(t, home, "plugin", "uninstall", "fixture", "--expected-generation", "0"); !strings.HasPrefix(got.Error.Message, "generation_invalid:") {
		t.Fatalf("--expected-generation 0: %+v, want generation_invalid", got.Error)
	}
	if got := runPluginOffline(t, home, "plugin", "uninstall", "Not An App"); !strings.HasPrefix(got.Error.Message, "app_id_invalid:") {
		t.Fatalf("an invalid app id: %+v, want app_id_invalid", got.Error)
	}
}

// The resident removes its approval of an installed app and the team's
// install admin uninstalls it, with the built aweb against the real registry
// and server. The cases are aw's (cli/go/cmd/aw/plugin_test.go:369-,
// plugin_uninstall_test.go): remove changes only this home's approval;
// uninstall changes only the server's installation, at the expected
// generation, and the server decides who may.
func TestTheResidentRemovesItsApprovalAndTheAdminUninstallsOnTheRealStack(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newOwnerActWorld(t, ctx, 2, false, func(origin string) []byte { return hookedManifest(t, origin, "") })
	run := func(home standinghome.Home, args ...string) hookRun { t.Helper(); return w.run(t, home, args...) }
	refusal := func(out hookRun) pluginRefusal {
		t.Helper()
		if out.exit == 0 {
			t.Fatalf("succeeded\nstdout: %s", out.stdout)
		}
		var refused pluginRefusal
		if err := json.Unmarshal(out.stdout, &refused); err != nil {
			t.Fatalf("refusal is not JSON: %v\nstdout: %s\nstderr: %s", err, out.stdout, out.stderr)
		}
		return refused
	}

	var installed pluginInstallOutput
	if err := json.Unmarshal(run(w.owner, "plugin", "install", w.appOrigin).must(t).stdout, &installed); err != nil || installed.Provenance == nil {
		t.Fatalf("install answered %v", err)
	}
	installedGeneration := installed.Provenance.RegisteredGeneration
	manifestPath := manifestPluginManifestPath(w.owner.Root, "fixture")
	manifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	approved := func() bool {
		t.Helper()
		catalog, err := loadAppApprovals(w.owner.Root)
		if err != nil {
			t.Fatal(err)
		}
		_, ok := catalog.Apps["fixture"]
		_, bound := catalog.Installations[w.teamID]["fixture"]
		return ok || bound
	}
	if !approved() {
		t.Fatal("the install did not approve the app")
	}

	// A member who is not an install admin is refused by the server, and the
	// installation stays.
	if got := refusal(run(w.other, "plugin", "uninstall", "fixture")); got.Error.HTTPStatus != http.StatusForbidden || got.Error.Reason != "admin_required" {
		t.Fatalf("uninstall by a member who is not an install admin: %+v, want 403 admin_required", got.Error)
	}

	// Remove withdraws this resident's approval only: the manifest stays, and
	// a second remove says there was nothing to withdraw.
	var removed pluginRemoveOutput
	if err := json.Unmarshal(run(w.owner, "plugin", "remove", "fixture").must(t).stdout, &removed); err != nil || !removed.ApprovalRemoved || removed.Name != "fixture" {
		t.Fatalf("remove answered %+v, %v", removed, err)
	}
	if approved() {
		t.Fatal("remove left the app approved")
	}
	if kept, err := os.ReadFile(manifestPath); err != nil || string(kept) != string(manifest) {
		t.Fatalf("remove changed the installed manifest: %v", err)
	}
	var second pluginRemoveOutput
	if err := json.Unmarshal(run(w.owner, "plugin", "remove", "fixture").must(t).stdout, &second); err != nil || !second.NotApproved || second.ApprovalRemoved {
		t.Fatalf("a second remove answered %+v, %v", second, err)
	}
	if out := run(w.owner, "plugin", "remove", "absent"); out.exit == 0 {
		t.Fatalf("removing an app this home never installed succeeded: %s", out.stdout)
	}

	// The install admin uninstalls at the current generation; the home's files
	// are untouched.
	var uninstalled pluginUninstallOutput
	if err := json.Unmarshal(run(w.owner, "plugin", "uninstall", "fixture").must(t).stdout, &uninstalled); err != nil {
		t.Fatal(err)
	}
	if uninstalled.AppID != "fixture" || uninstalled.State != "uninstalled" || uninstalled.InstallationID != installed.Provenance.RegisteredInstallationID || uninstalled.Generation <= installedGeneration {
		t.Fatalf("uninstall answered %+v; installed generation %d", uninstalled, installedGeneration)
	}
	if kept, err := os.ReadFile(manifestPath); err != nil || string(kept) != string(manifest) {
		t.Fatalf("uninstall changed the installed manifest: %v", err)
	}

	// A stale expected generation is the server's conflict, not retried.
	if got := refusal(run(w.owner, "plugin", "uninstall", "fixture", "--expected-generation", strconv.FormatInt(installedGeneration, 10))); got.Error.HTTPStatus != http.StatusConflict || got.Error.Reason != "generation_conflict" {
		t.Fatalf("uninstall at a stale generation: %+v, want 409 generation_conflict", got.Error)
	}
	// Uninstalling again reads the uninstalled installation and confirms it.
	var again pluginUninstallOutput
	if err := json.Unmarshal(run(w.owner, "plugin", "uninstall", "fixture").must(t).stdout, &again); err != nil || again.State != "uninstalled" || again.Generation != uninstalled.Generation {
		t.Fatalf("a second uninstall answered %+v, %v; want generation %d", again, err, uninstalled.Generation)
	}
}
