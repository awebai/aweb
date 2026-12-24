package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The resident updates an installed app with the built aweb against the real
// registry and server. The cases are aw's (cli/go/cmd/aw/plugin.go:313-358,
// 606-773): an update refetches the manifest from the recorded source and
// confirms it on the same installation; it needs this resident's approval,
// checked before anything is fetched; and a team installation that is no
// longer the approved one refuses it.
func TestTheResidentUpdatesAnInstalledAppOnTheRealStack(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newOwnerActWorld(t, ctx, 2, false, func(origin string) []byte { return hookedManifest(t, origin, "1.0.0") })
	run := func(home standinghome.Home, args ...string) hookRun { t.Helper(); return w.run(t, home, args...) }

	var installed pluginInstallOutput
	if err := json.Unmarshal(run(w.owner, "plugin", "install", w.appOrigin).must(t).stdout, &installed); err != nil || installed.Provenance == nil {
		t.Fatalf("install answered %v", err)
	}

	// A new version at the origin: update installs it on the same
	// installation and keeps when it was first installed.
	w.app.publish(hookedManifest(t, w.appOrigin, "2.0.0"))
	var updated pluginInstallOutput
	if err := json.Unmarshal(run(w.owner, "plugin", "update", "fixture").must(t).stdout, &updated); err != nil || updated.Provenance == nil {
		t.Fatalf("update answered %v", err)
	}
	got, was := updated.Provenance, installed.Provenance
	if got.AppVersion != "2.0.0" || got.Digest == was.Digest || got.RegisteredDigest != got.Digest {
		t.Fatalf("update recorded version %q digest %s (registered %s); install had digest %s", got.AppVersion, got.Digest, got.RegisteredDigest, was.Digest)
	}
	if got.RegisteredInstallationID != was.RegisteredInstallationID || got.RegisteredGeneration <= was.RegisteredGeneration || got.InstalledAt != was.InstalledAt {
		t.Fatalf("update changed the installation or its history: %+v, was %+v", got, was)
	}
	stored, err := os.ReadFile(manifestPluginManifestPath(w.owner.Root, "fixture"))
	if err != nil || string(stored) != string(hookedManifest(t, w.appOrigin, "2.0.0")) {
		t.Fatalf("the home does not hold the updated manifest: %v", err)
	}

	// Without this resident's approval, update refuses before fetching.
	run(w.owner, "plugin", "remove", "fixture").must(t)
	fetched := len(w.app.requests())
	if out := run(w.owner, "plugin", "update", "fixture"); out.exit == 0 || !refusalNamed(out, "app_not_approved:") {
		t.Fatalf("update without approval: exit %d\nstdout: %s\nstderr: %s", out.exit, out.stdout, out.stderr)
	}
	if n := len(w.app.requests()) - fetched; n != 0 {
		t.Fatalf("update without approval fetched from the app origin %d time(s)", n)
	}

	// Approved again, but the team's installation is uninstalled: no longer
	// the approved one, so update refuses.
	run(w.owner, "plugin", "install", w.appOrigin).must(t)
	run(w.owner, "plugin", "uninstall", "fixture").must(t)
	run(w.owner, "plugin", "update", "fixture").refused(t, "app_installation_changed")
}

// refusalNamed reports whether the JSON refusal's message starts with code,
// as aw's usage errors name theirs.
func refusalNamed(out hookRun, code string) bool {
	var refused pluginRefusal
	return json.Unmarshal(out.stdout, &refused) == nil && strings.HasPrefix(refused.Error.Message, code)
}
