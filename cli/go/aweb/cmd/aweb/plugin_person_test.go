package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// A person installs an app for their team with no agent's home, and the team's
// agents have it at once. The service decides who may, at each act.
func TestAPersonInstallsAnAppForTheirTeam(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	w := newRoleHolderWorld(t, ctx, func(origin, humanOrigin string) []byte { return holderManifest(t, origin, humanOrigin) })
	run := func(asked ...string) (commandRun, cliErrorBody) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		exit := runCLI(append(append([]string{"plugin"}, asked...), "--team", w.teamID, "--human", w.principal, "--human-domain", w.person.Domain), &stdout, &stderr)
		var refused cliErrorEnvelope
		_ = json.Unmarshal(stdout.Bytes(), &refused)
		return commandRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: exit}, refused.Error
	}
	teamHas := func() []any {
		t.Helper()
		return installedAppsOf(t, w.ownerActWorld.run(t, w.other, "plugin", "installed", "--team-id", w.teamID).must(t).stdout)["apps"].([]any)
	}

	// The team has the app: nothing is asked of the service that a member may
	// not do.
	if out, _ := run("install", w.appOrigin); out.exit != 0 || !strings.HasPrefix(string(out.stdout), w.teamID+" already has the app fixture, from "+w.appOrigin+". ") {
		t.Fatalf("an app that the team has: exit %d\n%s\n%s", out.exit, out.stdout, out.stderr)
	}
	w.ownerActWorld.run(t, w.owner, "plugin", "uninstall", "fixture").must(t)

	// A member who may not install one is told who may.
	who := "You may not install or uninstall apps for " + w.teamID + ". Ask an administrator of " + w.domain + "."
	for _, asked := range [][]string{{"install", w.appOrigin}, {"uninstall", "fixture"}} {
		out, refused := run(append(asked, "--json")...)
		if out.exit == 0 || refused.HTTPStatus != http.StatusForbidden || refused.Reason != "admin_required" || refused.Message != who {
			t.Fatalf("%v by a member who may not: exit %d %+v", asked, out.exit, refused)
		}
	}
	if got := teamHas(); len(got) != 0 {
		t.Fatalf("after the refusals the team has %v", got)
	}

	grantInstallAdmin(t, w.stack.Database, w.teamID, w.person.Person.DIDKey)
	out, _ := run("install", w.appOrigin, "--json")
	var installed teamInstallOutput
	if err := json.Unmarshal(out.stdout, &installed); err != nil || out.exit != 0 {
		t.Fatalf("install: exit %d (%v)\n%s\n%s", out.exit, err, out.stdout, out.stderr)
	}
	if installed.TeamID != w.teamID || installed.AppID != "fixture" || installed.Origin != w.appOrigin || installed.AlreadyInstalled || len(installed.GrantedScopes) == 0 || !slices.IsSorted(installed.GrantedScopes) {
		t.Fatalf("install answered %+v", installed)
	}
	if got := teamHas(); len(got) != 1 || got[0] != "fixture" {
		t.Fatalf("after the person's install the team has %v", got)
	}
	// An agent that installed nothing has the app's commands.
	w.ownerActWorld.run(t, w.other, "fixture", "help").must(t)

	if out, _ := run("uninstall", "fixture"); out.exit != 0 || !strings.HasPrefix(string(out.stdout), "Uninstalled fixture from team "+w.teamID+" ") {
		t.Fatalf("uninstall: exit %d\n%s\n%s", out.exit, out.stdout, out.stderr)
	}
	if got := teamHas(); len(got) != 0 {
		t.Fatalf("after the person's uninstall the team has %v", got)
	}
	if out, refused := run("uninstall", "absent", "--json"); out.exit == 0 || refused.Code != "app_not_installed" {
		t.Fatalf("an app that the team never had: exit %d %+v", out.exit, refused)
	}
	if out, refused := run("install", w.appOrigin, "--identity", "--json"); out.exit == 0 || !strings.HasPrefix(refused.Message, "--identity installs for the selected home's own identity") {
		t.Fatalf("a person's identity install: exit %d %+v", out.exit, refused)
	}
}
