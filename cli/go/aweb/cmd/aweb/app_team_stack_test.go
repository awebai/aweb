package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/appmanifest"
)

// A home calls the apps its team has installed, and only as they are
// installed, on the real registry and server (docs/app-installation-api.md,
// "Commands from the team's installation"; aweb-aekb item 5). One agent
// installs the app; another, whose home never did, lists it, reads its help
// and calls it as itself. An app that changed is not called until the team
// takes the change, and one the team removed is gone from every home, the
// one that installed it included.
func TestAHomeCallsTheAppsItsTeamInstalled(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newOwnerActWorld(t, ctx, 2, false, func(origin string) []byte { return hookedManifest(t, origin, "") })
	var callers []string
	w.app.handle(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		var claims struct {
			Team string `json:"team_id"`
		}
		payload, _ := base64.RawURLEncoding.DecodeString(r.Header.Get("X-AWEB-Signed-Payload"))
		_ = json.Unmarshal(payload, &claims)
		if claims.Team != w.teamID || r.Header.Get("X-AWID-Team-Certificate") == "" {
			t.Errorf("%s %s is not a request of %s: %s", r.Method, r.URL.Path, w.teamID, payload)
		}
		signer := strings.Fields(r.Header.Get("Authorization"))
		callers = append(callers, signer[1])
		_, _ = rw.Write([]byte(`{"ok":true}`))
	}))
	listed := func() []pluginListItem {
		t.Helper()
		var out pluginListOutput
		if err := json.Unmarshal(w.run(t, w.other, "plugin", "list").must(t).stdout, &out); err != nil {
			t.Fatal(err)
		}
		return out.Plugins
	}
	call := []string{"fixture", "workspace-list"}

	// Nobody has installed it: it is no command, and nothing reaches it.
	if out := w.run(t, w.other, call...); out.exit != 2 || !strings.Contains(string(out.stderr), `unknown command "fixture"`) || len(listed()) != 0 {
		t.Fatalf("before the install: exit %d\n%s", out.exit, out.stderr)
	}

	w.run(t, w.owner, "plugin", "install", w.appOrigin).must(t)
	if plugins := listed(); len(plugins) != 1 || plugins[0].Name != "fixture" || plugins[0].Origin != w.appOrigin || plugins[0].Path != "" ||
		plugins[0].ApprovalStatus != "needs_approval" || plugins[0].ApprovalCode != "app_installation_approval_required" || len(plugins[0].RecoveryCommand) == 0 {
		t.Fatalf("the other home lists %+v", plugins)
	}
	if help := w.run(t, w.other, "fixture", "--help").must(t); !strings.Contains(string(help.stdout), "workspace-list") || len(callers) != 0 {
		t.Fatalf("the app's help reached the app %d times:\n%s", len(callers), help.stdout)
	}
	if out := w.run(t, w.other, call...).must(t); !strings.Contains(string(out.stdout), `"ok":true`) {
		t.Fatalf("the call answered %s", out.stdout)
	}
	w.run(t, w.owner, call...).must(t)
	if len(callers) != 2 || callers[0] == callers[1] {
		t.Fatalf("the app was called by %v, want by each home as itself", callers)
	}

	// The app changes: a machine that does not keep the installed manifest
	// calls it as neither, until the team takes the change.
	changed := bytes.Replace(hookedManifest(t, w.appOrigin, "9.9.9"), []byte("\n"), []byte("\n\n"), 1)
	w.app.publish(changed)
	w.run(t, w.other, call...).refused(t, appmanifest.CodeVariantDigestMismatch)
	w.run(t, w.owner, call...).refused(t, appmanifest.CodeVariantDigestMismatch)
	if len(callers) != 2 {
		t.Fatal("a manifest the team did not install was called")
	}
	w.run(t, w.owner, "plugin", "update", "fixture").must(t)
	w.run(t, w.other, call...).must(t)

	// Apps that could not be read are not a team with none.
	unread := formatPluginList(pluginListOutput{TeamUnread: "the server is away"})
	if unread != "Your team's apps could not be read: the server is away\n" {
		t.Fatalf("an unread list says %q", unread)
	}

	// The team removes it.
	w.run(t, w.owner, "plugin", "uninstall", "fixture").must(t)
	for _, home := range []struct{ root string }{{w.other.Root}, {w.owner.Root}} {
		if out := w.run(t, resolvedHome(t, home.root), call...); out.exit != 2 || !strings.Contains(string(out.stderr), `unknown command "fixture"`) {
			t.Fatalf("after the uninstall, from %s: exit %d\n%s", home.root, out.exit, out.stderr)
		}
	}
	if len(callers) != 3 || len(listed()) != 0 {
		t.Fatalf("after the uninstall: %d calls, %v listed", len(callers), listed())
	}
}

// What a call costs beside the call itself, on the real registry and server
// (aweb-fable 3268c4ff: a call is the most frequent act there is). A
// machine's first call reads the team's installation and the manifest it
// pins; each later one reads the installation alone, whatever the app serves
// by then, and follows the team's next pin at once. A kept manifest whose
// bytes changed is not used.
func TestAnAppCallReadsOnlyItsInstallation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	receipts := filepath.Join(canonicalDir(t), "requests.jsonl")
	t.Setenv("AW_COMMAND_HTTP_RECEIPTS", receipts)
	w := newOwnerActWorld(t, ctx, 2, false, func(origin string) []byte { return hookedManifest(t, origin, "") })
	w.app.handle(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write([]byte(`{"ok":true}`)) }))
	w.run(t, w.owner, "plugin", "install", w.appOrigin).must(t)
	machine := canonicalDir(t)
	w.env = append(w.env, "HOME="+machine, "USERPROFILE="+machine, "XDG_CONFIG_HOME="+machine, "XDG_STATE_HOME="+machine)

	// service is what the server and the registry were asked.
	service := func() []string {
		t.Helper()
		raw, err := os.ReadFile(receipts)
		if err != nil {
			t.Fatal(err)
		}
		var found []string
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			var request struct{ Service, Method, Path string }
			if err := json.Unmarshal([]byte(line), &request); err != nil {
				t.Fatalf("%v: %s", err, line)
			}
			// The server polls the feed on its own clock.
			if request.Path == revocationFeed {
				continue
			}
			found = append(found, request.Service+" "+request.Method+" "+request.Path)
		}
		return found
	}
	call := func() (asked, app []string) {
		t.Helper()
		servedBefore, appBefore := len(service()), len(w.app.requests())
		w.run(t, w.other, "fixture", "workspace-list").must(t)
		return service()[servedBefore:], w.app.requests()[appBefore:]
	}
	want := func(when string, app []string, manifests int) {
		t.Helper()
		if len(app) != manifests+1 {
			t.Fatalf("%s: the app was asked %v, want %d reads of its manifest and the call", when, app, manifests)
		}
	}

	asked, app := call()
	t.Logf("the machine's first call asked the services %q and the app %q", asked, app)
	want("the first call", app, 2)
	asked, app = call()
	t.Logf("a later call asked the services %q and the app %q", asked, app)
	want("a later call", app, 0)
	if len(asked) != 1 || !strings.HasSuffix(asked[0], "/v1/apps/fixture/installation") {
		t.Fatalf("a later call asked %q, want the installation alone", asked)
	}

	// A kept file that is no longer its digest's is read again.
	kept, err := filepath.Glob(filepath.Join(machine, ".config", "*", "app-manifests", "*.json"))
	if err != nil || len(kept) != 1 {
		t.Fatalf("the machine keeps %v, %v", kept, err)
	}
	if err := os.WriteFile(kept[0], []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, app = call()
	want("a damaged kept manifest", app, 2)

	// The app serves another manifest: this machine calls it by the one the
	// team installed, and by the new one once the team takes it.
	w.app.publish(bytes.Replace(hookedManifest(t, w.appOrigin, "9.9.9"), []byte("\n"), []byte("\n\n"), 1))
	_, app = call()
	want("a manifest the team did not take", app, 0)
	w.run(t, w.owner, "plugin", "update", "fixture").must(t)
	_, app = call()
	want("the team's next pin", app, 2)
}
