package main

import (
	"context"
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

	// A home with a copy of its own follows the team as well.
	w.run(t, w.other, "plugin", "install", w.appOrigin).must(t)
	w.app.publish(hookedManifest(t, w.appOrigin, "2.0.0"))
	read().must(t) // The copy is the approved manifest: no other is read.
	reached := len(calls.requests())
	w.run(t, w.owner, "plugin", "update", "fixture").must(t)
	read().must(t) // Version 2, which the team approves now.
	w.app.publish(nil)
	if out := read(); out.exit == 0 {
		t.Fatalf("an older copy ran while the app served no manifest: %s", out.stdout)
	}
	w.run(t, w.owner, "fixture", "workspace-read", "--page_id", "p1").must(t) // It has the approved copy.
	if now := len(calls.requests()); now != reached+2 {
		t.Fatalf("the app was reached %d times, want 2", now-reached)
	}

	// The app serves another manifest than the one that the team approved.
	w.app.publish(hookedManifest(t, w.appOrigin, "3.0.0"))
	if out := read(); out.exit == 0 || !strings.Contains(string(out.stdout), "no longer serves the manifest") {
		t.Fatalf("an unapproved manifest: exit %d %s %s", out.exit, out.stdout, out.stderr)
	}

	// Uninstalled, it is no command any more, with a copy or without.
	w.run(t, w.owner, "plugin", "uninstall", "fixture").must(t)
	reached = len(calls.requests())
	if out := read(); out.exit == 0 || !strings.Contains(string(out.stdout)+string(out.stderr), "unknown command") {
		t.Fatalf("an uninstalled app: exit %d %s %s", out.exit, out.stdout, out.stderr)
	}
	if now := len(calls.requests()); now != reached {
		t.Fatal("an uninstalled app was reached")
	}
}
