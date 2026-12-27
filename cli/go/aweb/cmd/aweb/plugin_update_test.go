package main

import (
	"bytes"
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
	w := newOwnerActWorld(t, ctx, 2, false, func(origin string) []byte { return plainManifest(t, origin, "1.0.0") })
	run := func(home standinghome.Home, args ...string) hookRun { t.Helper(); return w.run(t, home, args...) }

	var installed pluginInstallOutput
	if err := json.Unmarshal(run(w.owner, "plugin", "install", w.appOrigin).must(t).stdout, &installed); err != nil || installed.Provenance == nil {
		t.Fatalf("install answered %v", err)
	}

	// A new version at the origin: update installs it on the same
	// installation and keeps when it was first installed.
	w.app.publish(plainManifest(t, w.appOrigin, "2.0.0"))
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
	if err != nil || string(stored) != string(plainManifest(t, w.appOrigin, "2.0.0")) {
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

// An app that works together with others is not updated by the plain update: a
// new version ends its bindings, those too that are on, and it says so before
// anybody is asked or anything is written. An agent of the team and a person
// meet the same, whether the version that the team has or the new one has them.
func TestAnAppThatWorksWithOthersIsNotUpdatedPlainly(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	hooked := func(origin, humanOrigin string) []byte { return holderManifest(t, origin, humanOrigin) }
	w := newRoleHolderWorld(t, ctx, hooked)
	grantInstallAdmin(t, w.stack.Database, w.teamID, w.person.Person.DIDKey)
	now := hooked(w.appOrigin, w.humanOrigin)
	version := func(version string) []byte {
		return bytes.Replace(now, []byte(`"version": "0.0.0"`), []byte(`"version": "`+version+`"`), 1)
	}
	asked, previous := 0, personAt
	personAt = func(p *personSelection) {
		previous(p)
		p.Confirm = func(string) (bool, error) { asked++; return true, nil }
	}
	t.Cleanup(func() { personAt = previous })
	person := func(args ...string) (string, cliErrorBody, int) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		exit := runCLI(append(append([]string{"plugin"}, args...), "--team", w.teamID, "--human", w.principal, "--human-domain", w.person.Domain), &stdout, &stderr)
		var refused cliErrorEnvelope
		_ = json.Unmarshal(stdout.Bytes(), &refused)
		return stdout.String(), refused.Error, exit
	}
	bindings := func() string {
		t.Helper()
		return string(w.ownerActWorld.run(t, w.other, "hooks", "bindings", "fixture").must(t).stdout)
	}
	// The agent's own approval ends with the installation that it was for, and
	// then only an install goes on.
	reinstalled := false
	team := teamInWords(w.teamID)
	unchanged := "fixture can't be updated for " + team + " yet. An update could interrupt how fixture works with other apps. We left the setup of " + team + " unchanged."
	cannot := unchanged + "\n\nThe service now offers a different version of fixture. Agents may be unable to use it until " + team + " can update. Don't remove fixture to update it: adding it again won't restore its connections."
	stays := func(what string) {
		t.Helper()
		before := bindings()
		if _, refused, exit := person("install", w.appOrigin, "--json"); exit == 0 || refused.Code != "app_update_ends_connections" || refused.Message != cannot || asked != 0 {
			t.Fatalf("%s, a person: exit %d %+v, asked %d times", what, exit, refused, asked)
		}
		for _, args := range [][]string{{"plugin", "install", w.appOrigin}, {"plugin", "update", "fixture"}} {
			if args[1] == "install" || !reinstalled {
				w.ownerActWorld.run(t, w.owner, args...).refused(t, "app_update_ends_connections")
			}
		}
		if now := bindings(); now != before {
			t.Fatalf("%s: the bindings are %s, and were %s", what, now, before)
		}
	}
	off := "Some connections aren't active yet."

	// The version that the team has: it says that they are not on, and the same
	// once one of the two is.
	if said, _, exit := person("install", w.appOrigin); exit != 0 || !strings.Contains(said, "already has this version of fixture.") || !strings.Contains(said, off) {
		t.Fatalf("installed, and its bindings pending: exit %d %s", exit, said)
	}
	// The same version with its permissions named: no other version is spoken of.
	scopes := "fixture:delete,fixture:export,fixture:human-input,fixture:lifecycle,fixture:read,fixture:usage,fixture:write"
	if _, refused, exit := person("install", w.appOrigin, "--grant-scope", scopes, "--json"); exit == 0 || refused.Code != "app_update_ends_connections" || refused.Message != unchanged || asked != 0 {
		t.Fatalf("the same version, its permissions named: exit %d %+v, asked %d times", exit, refused, asked)
	}
	w.ownerActWorld.app.publish(version("2.0.0"))
	stays("a new version with bindings")
	w.ownerActWorld.app.publish(withoutHooks(t, version("2.0.0")))
	stays("a new version that drops them")

	// Removed and added again, without any: updated as ever, and nothing said.
	w.ownerActWorld.run(t, w.owner, "plugin", "uninstall", "fixture").must(t)
	if said, _, exit := person("install", w.appOrigin); exit != 0 || asked != 1 || strings.Contains(said, "connections") {
		t.Fatalf("an app without bindings: exit %d, asked %d times: %s", exit, asked, said)
	}
	w.ownerActWorld.app.publish(withoutHooks(t, version("3.0.0")))
	if said, _, exit := person("install", w.appOrigin); exit != 0 || asked != 2 || !strings.Contains(said, "fixture is updated on ") {
		t.Fatalf("its update: exit %d, asked %d times: %s", exit, asked, said)
	}
	asked, reinstalled = 0, true
	w.ownerActWorld.app.publish(version("4.0.0"))
	stays("a new version that is the first with bindings")
}

// refusalNamed reports whether the JSON refusal's message starts with code,
// as aw's usage errors name theirs.
func refusalNamed(out hookRun, code string) bool {
	var refused pluginRefusal
	return json.Unmarshal(out.stdout, &refused) == nil && strings.HasPrefix(refused.Error.Message, code)
}
