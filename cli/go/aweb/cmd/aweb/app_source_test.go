package main

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// What the team's admin installed, an ordinary agent of the team uses with
// nothing installed in its own home, and it follows the team's installation.
func TestAnAgentUsesItsTeamsAppWithNoInstallOfItsOwn(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	w := newOwnerActWorld(t, ctx, 2, false, func(origin string) []byte { return hookedManifest(t, origin, "1.0.0") })
	calls := &workspaceApp{}
	w.app.handle(calls)
	read := func() hookRun { return w.run(t, w.other, "fixture", "workspace-read", "--page_id", "p1") }

	if out := read(); out.exit == 0 || !strings.Contains(string(out.stdout)+string(out.stderr), "unknown command") {
		t.Fatalf("an app that nobody installed: exit %d %s %s", out.exit, out.stdout, out.stderr)
	}
	w.run(t, w.owner, "plugin", "install", w.appOrigin).must(t)
	if out := read().must(t); strings.TrimSpace(string(out.stdout)) != `{"page":"p1"}` {
		t.Fatalf("the agent printed %s", out.stdout)
	}
	if help := w.run(t, w.other, "fixture", "help").must(t); !strings.Contains(string(help.stdout), "workspace-read") {
		t.Fatalf("the app's help: %s", help.stdout)
	}
	if _, err := os.Stat(filepath.Join(w.other.Root, pluginsDir)); !os.IsNotExist(err) {
		t.Fatalf("the agent's home holds an install: %v", err)
	}

	// The app serves another manifest than the one that the team approved.
	w.app.publish(hookedManifest(t, w.appOrigin, "2.0.0"))
	if out := read(); out.exit == 0 || !strings.Contains(string(out.stdout), "no longer serves the manifest") {
		t.Fatalf("an unapproved manifest: exit %d %s %s", out.exit, out.stdout, out.stderr)
	}
	// Nor does a home's own copy stand in for the approved one.
	if out := w.run(t, w.owner, "fixture", "workspace-read", "--page_id", "p1"); out.exit == 0 {
		t.Fatalf("the admin's own copy ran beside an unapproved manifest: %s", out.stdout)
	}
	w.app.publish(hookedManifest(t, w.appOrigin, "1.0.0"))
	read().must(t)

	w.run(t, w.owner, "plugin", "uninstall", "fixture").must(t)
	before := len(calls.requests())
	if out := read(); out.exit == 0 {
		t.Fatalf("an uninstalled app was called: %s", out.stdout)
	}
	if after := calls.requests(); len(after) != before || after[0].Method != http.MethodGet {
		t.Fatalf("an uninstalled app was reached: %d requests, then %d", before, len(after))
	}
}
