//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/internal/appmanifest"
	"github.com/awebai/aw/aweb/internal/grantapps"
	"github.com/creack/pty"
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
	// What the person is asked, and answers.
	questions, answer := []string{}, func() (bool, error) { return true, nil }
	previous := personAt
	personAt = func(p *personSelection) {
		previous(p)
		p.Confirm = func(question string) (bool, error) {
			questions = append(questions, question)
			return answer()
		}
	}
	t.Cleanup(func() { personAt = previous })
	teamHas := func() []any {
		t.Helper()
		return installedAppsOf(t, w.ownerActWorld.run(t, w.other, "plugin", "installed", "--team-id", w.teamID).must(t).stdout)["apps"].([]any)
	}

	// An agent does not act as its person, and nothing is asked of the service:
	// the app stays, and the person gets the command.
	t.Run("an agent's session", func(t *testing.T) {
		t.Setenv("CLAUDECODE", "1")
		for _, asked := range [][]string{{"install", w.appOrigin, "--grant-scope", "fixture:read"}, {"uninstall", "fixture"}, {"uninstall", "fixture", "--expected-generation", "3"}} {
			out, refused := run(append(slices.Clone(asked), "--json")...)
			if out.exit == 0 || refused.Code != "person_required" || !strings.HasSuffix(refused.Message, "\n  "+shellCommand(append(append([]string{"aweb", "plugin"}, asked...), "--team", w.teamID)...)) || len(out.stderr) != 0 {
				t.Fatalf("%v in an agent's session: exit %d %+v\n%s", asked, out.exit, refused, out.stderr)
			}
		}
		if got := teamHas(); len(got) != 1 {
			t.Fatalf("an agent changed the team's apps: %v", got)
		}
	})

	// The team has the app: nothing is asked of the service that a member may
	// not do.
	if out, _ := run("install", w.appOrigin); out.exit != 0 || !strings.HasPrefix(string(out.stdout), teamInWords(w.teamID)+" already has this version of fixture. Some connections aren't active yet.\nFeatures that need those connections are unavailable.\n\nAddress: "+w.appOrigin+"\n") {
		t.Fatalf("an app that the team has: exit %d\n%s\n%s", out.exit, out.stdout, out.stderr)
	}
	w.ownerActWorld.run(t, w.owner, "plugin", "uninstall", "fixture").must(t)

	// A member who may not install one is told who may.
	who := "You may not install or uninstall apps for " + w.teamID + ". Ask an administrator of " + w.domain + "."
	for _, asked := range [][]string{{"install", w.appOrigin}, {"uninstall", "fixture"}} {
		out, refused := run(append(slices.Clone(asked), "--json")...)
		if out.exit == 0 || refused.HTTPStatus != http.StatusForbidden || refused.Reason != "admin_required" || refused.Message != who {
			t.Fatalf("%v by a member who may not: exit %d %+v", asked, out.exit, refused)
		}
	}
	if got := teamHas(); len(got) != 0 {
		t.Fatalf("after the refusals the team has %v", got)
	}

	grantInstallAdmin(t, w.stack.Database, w.teamID, w.person.Person.DIDKey)

	// The question comes first, with what the app asks for. A no, and no
	// terminal to answer at, change nothing; --grant-scope is a yes to what it
	// names and to no more.
	scopes := []string{"fixture:delete", "fixture:export", "fixture:human-input", "fixture:lifecycle", "fixture:read", "fixture:usage", "fixture:write"}
	questions = nil
	answer = func() (bool, error) { return false, nil }
	if out, refused := run("install", w.appOrigin, "--json"); out.exit == 0 || refused.Code != "install_not_confirmed" || refused.Message != "fixture wasn't added. Nothing has changed." {
		t.Fatalf("a no: exit %d %+v", out.exit, refused)
	}
	if len(questions) != 1 || !strings.HasPrefix(questions[0], "fixture at "+w.appOrigin+"\n") || !strings.HasSuffix(questions[0], "\nRequested permissions: "+strings.Join(scopes, ", ")+"\n\nfixture works together with other apps. That can't be turned on from here yet, so it stays off.\nAdd fixture ("+w.appOrigin+") to "+teamInWords(w.teamID)+"? [y/N] ") {
		t.Fatalf("the person was asked %q", questions)
	}
	// With every permission named a person at a terminal is asked all the same.
	questions = nil
	if out, refused := run("install", w.appOrigin, "--grant-scope", strings.Join(scopes, ","), "--json"); out.exit == 0 || refused.Code != "install_not_confirmed" || len(questions) != 1 {
		t.Fatalf("all named, and a no: exit %d %+v, asked %q", out.exit, refused, questions)
	}
	// With a part named nothing is added, and nothing asked.
	answer = func() (bool, error) { return true, nil }
	questions = nil
	says := "fixture asks for more than you named: fixture:usage, fixture:write. Nothing was added. To see everything that it asks for and decide, run:\n  " +
		shellCommand("aweb", "plugin", "install", w.appOrigin, "--team", w.teamID)
	if out, refused := run("install", w.appOrigin, "--grant-scope", strings.Join(scopes[:5], ","), "--json"); out.exit == 0 || refused.Code != "scopes_not_named" || refused.Message != says || len(questions) != 0 {
		t.Fatalf("a part named: exit %d %+v, asked %q", out.exit, refused, questions)
	}
	if got := teamHas(); len(got) != 0 {
		t.Fatalf("without a yes the team has %v", got)
	}
	questions = nil
	out, _ := run("install", w.appOrigin, "--grant-scope", strings.Join(scopes, ", "), "--json")
	if len(questions) != 1 {
		t.Fatalf("a person at a terminal was asked %q", questions)
	}
	var installed teamInstallOutput
	if err := json.Unmarshal(out.stdout, &installed); err != nil || out.exit != 0 {
		t.Fatalf("install: exit %d (%v)\n%s\n%s", out.exit, err, out.stdout, out.stderr)
	}
	if installed.TeamID != w.teamID || installed.AppID != "fixture" || installed.Origin != w.appOrigin || installed.AlreadyInstalled || !slices.Equal(installed.GrantedScopes, scopes) {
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

// A person whose key the service holds reads the apps of their team in their
// signed-in session. An answer without a list is no empty list.
func TestAPersonWhoseKeyTheServiceHoldsListsTheAppsOfTheirTeam(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	team, empty, unread := "product:"+w.domain, "empty:"+w.domain, "unread:"+w.domain
	h := &heldPersonService{t: t, person: w.person, resolver: w.stack.TXTResolver(),
		memberships: map[string]string{team: "member", empty: "member", unread: "member"},
		apps:        map[string][]string{team: {"secrets", "tasks"}, empty: {}}}
	selection := signInHeld(t, ctx, h)
	previous := teamServiceResolver
	teamServiceResolver = h.resolver
	t.Cleanup(func() { teamServiceResolver = previous })
	read := func(teamID string) (commandRun, cliErrorBody) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		exit := runCLI([]string{"plugin", "installed", "--team-id", teamID, "--human", selection.ID, "--human-domain", selection.Domain, "--json"}, &stdout, &stderr)
		var refused cliErrorEnvelope
		_ = json.Unmarshal(stdout.Bytes(), &refused)
		return commandRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: exit}, refused.Error
	}
	for teamID, apps := range map[string][]any{team: {"secrets", "tasks"}, empty: {}} {
		out, _ := read(teamID)
		if out.exit != 0 {
			t.Fatalf("read the apps of %s: exit %d %s %s", teamID, out.exit, out.stdout, out.stderr)
		}
		if got := installedAppsOf(t, out.stdout); got["team_id"] != teamID || !slices.Equal(got["apps"].([]any), apps) {
			t.Fatalf("the apps of %s: %v", teamID, got)
		}
	}
	// With no team named it is their one team; with several, those are named.
	in := func(teams ...string) {
		h.organizations = []map[string]any{{"domain": w.domain, "registry_origin": h.person.Person.RegistryURL, "person_id": selection.ID,
			"custody": "service", "admin_team_id": "admin:" + w.domain, "teams": append([]string{"admin:" + w.domain}, teams...)}}
	}
	in(team)
	if out, _ := read(""); out.exit != 0 || installedAppsOf(t, out.stdout)["team_id"] != team {
		t.Fatalf("the apps of their one team: exit %d %s %s", out.exit, out.stdout, out.stderr)
	}
	in(empty)
	if out, _ := read(""); out.exit != 0 || installedAppsOf(t, out.stdout)["team_id"] != empty {
		t.Fatalf("one team without apps is named: exit %d %s", out.exit, out.stdout)
	}
	// Two teams, and two of one name in two organizations: each command is
	// whole, and does what it says when it is run as it is printed.
	in(team, empty)
	for _, elsewhere := range []string{"", "product:elsewhere.example"} {
		teams := []string{empty, team}
		if elsewhere != "" {
			h.memberships[elsewhere], h.apps[elsewhere] = "member", []string{"logs"}
			h.organizations = append(h.organizations, map[string]any{"domain": "elsewhere.example", "registry_origin": h.person.Person.RegistryURL, "person_id": selection.ID,
				"custody": "service", "admin_team_id": "admin:elsewhere.example", "teams": []string{elsewhere}})
			teams = append(teams, elsewhere)
			slices.Sort(teams)
		}
		want := "You belong to several teams. Run the command for the team whose apps you want to see.\n"
		for _, teamID := range teams {
			want += "\n  aweb plugin installed --team-id " + teamID
		}
		_, refused := read("")
		if refused.Message != want {
			t.Fatalf("no team named by a person in %v: %+v", teams, refused)
		}
		_, commands, _ := strings.Cut(refused.Message, "\n\n")
		for i, command := range strings.Split(commands, "\n") {
			words := strings.Fields(command)
			var stdout, stderr bytes.Buffer
			exit := runCLI(append(words[1:], "--human", selection.ID, "--human-domain", selection.Domain, "--json"), &stdout, &stderr)
			if exit != 0 || installedAppsOf(t, stdout.Bytes())["team_id"] != teams[i] {
				t.Fatalf("%q: exit %d %s %s", command, exit, stdout.String(), stderr.String())
			}
		}
	}
	// The person at their own terminal: they type the command alone, and then
	// each command as it was printed to them, unchanged.
	noHomeSelected(t)
	atTerminal(t, nil)
	t.Chdir(t.TempDir())
	typed := func(line string) (string, string, int) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		exit := runCLI(strings.Fields(line)[1:], &stdout, &stderr)
		return stdout.String(), stderr.String(), exit
	}
	out, said, exit := typed("aweb plugin installed")
	if exit == 0 || out != "" {
		t.Fatalf("no team named at a terminal: exit %d\n%s%s", exit, out, said)
	}
	shown := map[string]string{}
	for _, line := range strings.Split(said, "\n") {
		if strings.HasPrefix(line, "  aweb ") {
			listed, told, exit := typed(line)
			if exit != 0 {
				t.Fatalf("%q as printed: exit %d\n%s%s", line, exit, listed, told)
			}
			shown[strings.TrimSpace(line)] = listed
		}
	}
	if want := map[string]string{
		"aweb plugin installed --team-id " + team:                   "Apps of " + team + ":\n  secrets\n  tasks\n",
		"aweb plugin installed --team-id " + empty:                  empty + " has installed no apps.\n",
		"aweb plugin installed --team-id product:elsewhere.example": "Apps of product:elsewhere.example:\n  logs\n",
	}; !maps.Equal(shown, want) {
		t.Fatalf("the printed commands show %q, want %q; all that was said:\n%s", shown, want, said)
	}
	h.organizations = nil
	if _, refused := read(""); refused.Message != "You haven't joined a team yet. Ask an administrator of your organization to invite you to one." {
		t.Fatalf("a person in no team: %+v", refused)
	}
	h.organizationsDown = true
	if _, refused := read(""); refused.Message != "We couldn't check which teams you belong to. Try again in a moment." || refused.Code != "teams_unread" {
		t.Fatalf("teams that could not be read: %+v", refused)
	}
	h.organizationsDown = false
	// They add and remove one on the service's own page, and nothing is changed
	// here. A request to the service that it does not know fails the test.
	change := func(asked ...string) string {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if exit := runCLI(append([]string{"plugin"}, append(asked, "--team", team, "--human", selection.ID, "--human-domain", selection.Domain)...), &stdout, &stderr); exit == 0 {
			t.Fatalf("%v: %s", asked, stdout.String())
		}
		return stderr.String()
	}
	changes := [][]string{{"install", "https://app.invalid"}, {"uninstall", "tasks"}}
	for _, asked := range changes {
		if said := change(asked...); !strings.Contains(said, "You can't add or remove apps in this organization yet. Nothing has changed.") {
			t.Fatalf("%v at a service without the page: %s", asked, said)
		}
	}
	page := h.origin + "/organisations/" + w.domain + "/teams/product/apps"
	h.appsPage = page
	for i, want := range []string{
		"Nothing has changed. Open this link in your browser to review the app at https://app.invalid for product at " + w.domain + ".\n  " + page + "?add=https%3A%2F%2Fapp.invalid",
		"Nothing has been removed. Open this link in your browser to see what removing tasks from product at " + w.domain + " would do.\n  " + page + "/remove?app=tasks",
	} {
		if said := change(changes[i]...); !strings.HasSuffix(strings.TrimSpace(said), want) {
			t.Fatalf("%v: %s", changes[i], said)
		}
	}
	for _, elsewhere := range []string{"https://elsewhere.example/apps", strings.Replace(page, "://", "://you@", 1), page + "?x=1", page + "#x"} {
		h.appsPage = elsewhere
		if said := change(changes[0]...); !strings.Contains(said, "that is not its own") || strings.Contains(said, elsewhere) {
			t.Fatalf("a page at %s: %s", elsewhere, said)
		}
	}
	for teamID, code := range map[string]string{unread: "apps_answer_invalid", "elsewhere:" + w.domain: "team_membership_missing"} {
		if out, refused := read(teamID); out.exit == 0 || refused.Code != code {
			t.Fatalf("read the apps of %s: exit %d %+v, want %s", teamID, out.exit, refused, code)
		}
	}
	// An agent gets the command for its person before their sign-in is opened:
	// here it cannot be.
	login := filepath.Join(selection.Home, "login.json")
	if err := os.Rename(login, login+".away"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAUDECODE", "1")
	for _, asked := range changes {
		if said := change(asked...); !strings.Contains(said, "\n  "+shellCommand("aweb", "plugin", asked[0], asked[1], "--team", team)) {
			t.Fatalf("%v with a sign-in that cannot be opened: %s", asked, said)
		}
	}
}

// An agent that does not name its person is told the same, with the command.
func TestAnAgentsSessionHandsTheInstallToItsPerson(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	t.Setenv("CLAUDECODE", "1")
	t.Chdir(canonicalDir(t))
	var stdout, stderr bytes.Buffer
	exit := runCLI([]string{"plugin", "install", "https://app.invalid", "--team", "product:" + w.domain, "--json"}, &stdout, &stderr)
	var refused cliErrorEnvelope
	_ = json.Unmarshal(stdout.Bytes(), &refused)
	if exit == 0 || refused.Error.Code != "person_required" || !strings.HasSuffix(refused.Error.Message, "\n  aweb plugin install https://app.invalid --team product:"+w.domain) {
		t.Fatalf("exit %d %s %s", exit, stdout.String(), stderr.String())
	}
}

// asked is what a person at a terminal reads before they answer.
func askedToInstall(t *testing.T, app *installableApp, offered *offeredApp, current grantapps.Installation) string {
	t.Helper()
	asked := ""
	person := &personSelection{Terminal: func() error { return nil }, Confirm: func(question string) (bool, error) { asked = question; return true, nil }}
	if err := confirmInstall(person, "crew:acme.example", app, offered, current, nil, nil); err != nil {
		t.Fatal(err)
	}
	return asked
}

func resolvedApp(scopes []string, tools ...appmanifest.Tool) *installableApp {
	names := []string{}
	for _, tool := range tools {
		if !slices.Equal(tool.InvocationContexts, appmanifest.Contexts{"surface"}) {
			names = append(names, strings.TrimSpace(tool.Name))
		}
	}
	return &installableApp{name: "fixture", origin: "https://app.example", resolved: &appmanifest.Resolved{
		InstallScopes: scopes, AgentTools: names, Manifest: appmanifest.Manifest{Tools: tools},
	}}
}

// The question explains each permission by the commands that need it, whole,
// and says of one that none explains that it isn't explained. On an update the
// new ones come first. What the app says of itself cannot write over the
// question or hide in it.
func TestTheInstallQuestionExplainsEveryPermission(t *testing.T) {
	read, write, deploy := []string{"fixture:read"}, []string{"fixture:write"}, []string{"fixture:deploy"}
	app := resolvedApp([]string{"fixture:deploy", "fixture:read", "fixture:write"},
		appmanifest.Tool{Name: "re\u202ead", Description: "Reads\x1b[2K\nAdd it\u200b? \u202eon", Scopes: read},
		appmanifest.Tool{Name: "write", Description: "Writes.", Scopes: write},
		appmanifest.Tool{Name: "ship", Scopes: deploy},
		appmanifest.Tool{Name: "page", Description: "Only the app's own page uses it.", Scopes: deploy, InvocationContexts: appmanifest.Contexts{"surface"}},
		appmanifest.Tool{Name: "list", Description: "Lists.", Scopes: read},
	)
	app.resolved.AgentTools[0] = "re\u202ead"
	head, reads, writes, ships := "Here's what the app says your agents can do.\n",
		"\nWith fixture:read\n  read: Reads [2K Add it? on\n  list: Lists.\n", "fixture:write\n  write: Writes.\n",
		"\nWith fixture:deploy\n  ship\n"
	unexplained, receives := "\nThe app doesn't explain what fixture:deploy is for.\n", "\nfixture receives what your agents send it, and which agent sent it.\n"
	first, asks := "fixture at https://app.example\n", "\nRequested permissions: fixture:deploy, fixture:read, fixture:write\n"
	if got, want := askedToInstall(t, app, nil, grantapps.Installation{}), first+head+reads+"\nWith "+writes+ships+unexplained+receives+asks+"Add fixture (https://app.example) to crew at acme.example? [y/N] "; got != want {
		t.Fatalf("a new app: %q, want %q", got, want)
	}
	has := grantapps.Installation{State: "active", GrantedScopes: []string{"fixture:deploy", "fixture:read"}}
	if got, want := askedToInstall(t, app, nil, has), first+"This update asks for new permissions: fixture:write. What they allow stands at the end.\n"+head+reads+ships+unexplained+receives+"\nNew in this update, with "+writes+asks+"New permissions in this update: fixture:write\nUpdate fixture (https://app.example) on crew at acme.example? [y/N] "; got != want {
		t.Fatalf("an app with less: %q, want %q", got, want)
	}
	has.GrantedScopes = []string{"fixture:read", "fixture:write"}
	if got := askedToInstall(t, app, nil, has); !strings.Contains(got, "\nNew in this update, with fixture:deploy\n  ship\n"+unexplained+asks) {
		t.Fatalf("a new permission that nothing explains: %q", got)
	}
	refuses := &personSelection{Terminal: func() error { return nil }, Confirm: func(string) (bool, error) { return false, nil }}
	if err := confirmInstall(refuses, "crew:acme.example", app, nil, has, nil, nil); err == nil || err.Error() != "fixture wasn't updated. Nothing has changed." {
		t.Fatalf("a no to an update: %v", err)
	}
	if got := askedToInstall(t, resolvedApp(nil), nil, grantapps.Installation{}); !strings.Contains(got, "This app lists no commands for your agents.\n") || !strings.Contains(got, "No team permissions requested\n") {
		t.Fatalf("an app without commands: %q", got)
	}
}

// Nothing that decides is cut off: not the one new ability at command 13, nor
// the words of a description after its first 160 characters.
func TestTheInstallQuestionCutsNothingOff(t *testing.T) {
	tools := []appmanifest.Tool{}
	for i := range 12 {
		tools = append(tools, appmanifest.Tool{Name: fmt.Sprintf("read-%d", i), Description: "Reads.", Scopes: []string{"fixture:read"}})
	}
	deciding := strings.Repeat("Tidies up the list. ", 12) + "It deletes what somebody else wrote."
	tools = append(tools, appmanifest.Tool{Name: "tidy", Description: deciding, Scopes: []string{"fixture:admin"}})
	app := resolvedApp([]string{"fixture:admin", "fixture:read"}, tools...)
	got := askedToInstall(t, app, nil, grantapps.Installation{State: "active", GrantedScopes: []string{"fixture:read"}})
	if !strings.Contains(got, "\nNew in this update, with fixture:admin\n  tidy: "+deciding+"\n\nRequested permissions: ") || strings.Count(got, deciding) != 1 || !strings.Contains(got, "read-0: Reads.") || !strings.Contains(got, "read-11: Reads.") {
		t.Fatalf("the question: %q", got)
	}
}

// The receipt says what stands, when a permanent agent has it, and how to go on.
func TestTheInstallReceiptSaysWhatStands(t *testing.T) {
	out := teamInstallOutput{TeamID: "main:acme.example", AppID: "tasks", Origin: "https://tasks.example", GrantedScopes: []string{"tasks.read"}, name: "Tasks"}
	rest := "\n\nAddress: https://tasks.example\nPermissions granted: tasks.read\n\nRun aweb tasks help to see the commands.\n"
	if got, want := formatTeamInstall(out), "Tasks is connected to main at acme.example. Permanent agents get it the next time they start."+rest; got != want {
		t.Fatalf("added: %q", got)
	}
	out.updated = true
	if got, want := formatTeamInstall(out), "Tasks is updated on main at acme.example. Permanent agents get the update the next time they start."+rest; got != want {
		t.Fatalf("updated: %q", got)
	}
	out.connections = connectionsOn
	if got := formatTeamInstall(out); !strings.Contains(got, "is updated on") || !strings.HasSuffix(got, rest) {
		t.Fatalf("its connections active: %q", got)
	}
	// Not active, or not known: what stands, and nothing of using it next.
	facts := "\n\nAddress: https://tasks.example\nPermissions granted: tasks.read\n"
	const inactive, unknown = "Some connections aren't active yet.\nFeatures that need those connections are unavailable.", "We couldn't check whether its connections are active."
	for _, c := range []struct {
		already, updated bool
		connections      appConnections
		want             string
	}{
		{false, false, connectionsOff, "Tasks was added to main at acme.example, but s" + inactive[1:]},
		{false, true, connectionsOff, "Tasks was updated for main at acme.example, but s" + inactive[1:]},
		{true, true, connectionsOff, "main at acme.example already has this version of Tasks. " + inactive},
		{false, false, connectionsUnread, "Tasks was added to main at acme.example.\n" + unknown},
		{true, true, connectionsUnread, "main at acme.example already has this version of Tasks.\n" + unknown},
	} {
		of := out
		of.AlreadyInstalled, of.updated, of.connections = c.already, c.updated, c.connections
		if got := formatTeamInstall(of); got != c.want+facts {
			t.Fatalf("%+v: %q", c, got)
		}
	}
	out.connections = connectionsNone
	out.GrantedScopes = nil
	if got := formatTeamInstall(out); !strings.Contains(got, "\nNo team permissions were granted.\n") {
		t.Fatalf("without permissions: %q", got)
	}
}

// Connections that start or are off: the receipt says so, of recording where it
// is known to be that, and gives the one command that asks again or turns them on.
func TestTheInstallReceiptSaysHowConnectionsStand(t *testing.T) {
	out := teamInstallOutput{TeamID: "main:acme.example", AppID: "secrets", Origin: "https://secrets.example", name: "Secrets", updated: true, connections: connectionsStarting}
	rest := "\n  " + shellCommand("aweb", "plugin", "install", "https://secrets.example", "--team", "main:acme.example") + "\n\nAddress: https://secrets.example\nNo team permissions were granted.\n"
	kept := &recording{recorder: "Logs", stops: []string{"Secrets"}}
	missing := &recording{recorder: "Logs", stops: []string{"Secrets"}, other: &offeredApp{AppID: "logs", Origin: "https://logs.example"}, missing: true, stands: connectionsOff}
	off := &recording{recorder: "Logs", stops: []string{"Secrets"}, other: missing.other, stands: connectionsOff}
	logs := shellCommand("aweb", "plugin", "install", "https://logs.example", "--team", "main:acme.example")
	for _, c := range []struct {
		stand     appConnections
		recording *recording
		refused   string
		want      string
	}{
		{connectionsStarting, kept, "", "Secrets was updated for main at acme.example. Recording is starting. Agents in main can use Secrets once recording is on.\n\nTo check again, run:"},
		{connectionsStarting, nil, "", "Secrets was updated for main at acme.example. Some connections are starting. Features that need them are available once they're active.\n\nTo check again, run:"},
		{connectionsOff, kept, "no", "Secrets was updated for main at acme.example. Recording is off. No agent in main can use Secrets.\nIt couldn't be turned on: no\n\nTo turn recording back on, run:"},
		{connectionsOff, nil, "no", "Secrets was updated for main at acme.example. Some connections aren't active. Features that need those connections are unavailable.\nIt couldn't be turned on: no\n\nTo turn them on, run:"},
	} {
		of := out
		of.connections, of.own, of.canTurnOn, of.recording, of.Refused = c.stand, c.stand, true, c.recording, c.refused
		if got := formatTeamInstall(of); got != c.want+rest {
			t.Fatalf("%+v: %q", c, got)
		}
	}
	// Where the same command can't help, it isn't given: the app that records is
	// what is missing or off, or the team's key isn't here.
	facts := "\n\nAddress: https://secrets.example\nNo team permissions were granted.\n"
	own := shellCommand("aweb", "plugin", "install", "https://secrets.example", "--team", "main:acme.example")
	const isOff = "Secrets was updated for main at acme.example. Recording is off. No agent in main can use Secrets.\n\n"
	for _, c := range []struct {
		own                  appConnections
		recording            *recording
		canTurnOn, elsewhere bool
		want                 string
	}{
		{connectionsStarting, missing, true, false, "main at acme.example doesn't have Logs, which records the use of Secrets. Until that changes, no agent in main can use Secrets. To add it, run:\n  " + logs},
		{connectionsOn, off, true, false, "Recording in main's Logs is off. Until that changes, no agent in main can use Secrets. To turn it on, run:\n  " + logs},
		{connectionsOff, off, true, false, "Recording in main's Logs is off. Until that changes, no agent in main can use Secrets. To turn it on, run:\n  " + logs + "\nTo turn recording back on, run:\n  " + own},
		{connectionsOff, kept, false, false, "It can't be turned on from here yet."},
		{connectionsOff, kept, false, true, "Whoever keeps the key of main at acme.example turns it on, on the computer that has it, with:\n  " + own},
	} {
		of := out
		of.connections, of.own, of.recording, of.canTurnOn, of.elsewhere = connectionsOff, c.own, c.recording, c.canTurnOn, c.elsewhere
		if got := formatTeamInstall(of); got != isOff+c.want+facts {
			t.Fatalf("%+v: %q", c, got)
		}
	}
}

// Where nobody can be asked, only every permission named is a yes.
func TestAnInstallInAScriptNeedsEveryPermissionNamed(t *testing.T) {
	app := &installableApp{name: "fixture", origin: "https://app.example", resolved: &appmanifest.Resolved{InstallScopes: []string{"fixture:read", "fixture:write"}}}
	person := &personSelection{
		Terminal: func() error { return errors.New("no terminal here") },
		Confirm:  func(string) (bool, error) { t.Error("somebody was asked"); return true, nil },
	}
	for named, code := range map[string]string{"": "confirmation_required", "fixture:read": "scopes_not_named", "fixture:read,fixture:write": "", "fixture:read,fixture:other": "scope_not_requested"} {
		var scopes []string
		if named != "" {
			scopes = strings.Split(named, ",")
		}
		err := confirmInstall(person, "crew:acme.example", app, nil, grantapps.Installation{}, scopes, nil)
		var refused *refusal
		if code == "" && err != nil || code != "" && (!errors.As(err, &refused) || refused.code != code) {
			t.Errorf("--grant-scope %q: %v, want %q", named, err, code)
		}
	}
}

// At a real terminal, the command that an agent hands to its person, with
// every permission named, shows the app and waits for the answer.
func TestAHandedOverInstallAsksAtARealTerminal(t *testing.T) {
	const child = "AWEB_TEST_CONFIRM_INSTALL"
	if os.Getenv(child) != "" {
		app := &installableApp{name: "fixture", origin: "https://app.example", resolved: &appmanifest.Resolved{InstallScopes: []string{"fixture:read"}}}
		fmt.Printf("answered: %v\n", confirmInstall(&personSelection{}, "crew:acme.example", app, nil, grantapps.Installation{}, []string{"fixture:read"}, nil))
		return
	}
	for answer, want := range map[string]string{"y\n": "answered: <nil>", "\n": "answered: fixture wasn't added. Nothing has changed."} {
		command := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestAHandedOverInstallAsksAtARealTerminal$")
		for _, entry := range os.Environ() {
			if name, _, _ := strings.Cut(entry, "="); !slices.Contains(agentRuntimeMarkers, name) {
				command.Env = append(command.Env, entry)
			}
		}
		command.Env = append(command.Env, child+"=1")
		terminal, err := pty.Start(command)
		if err != nil {
			t.Fatal(err)
		}
		defer terminal.Close()
		shown, buffer := "", make([]byte, 4096)
		for asked := false; ; {
			n, err := terminal.Read(buffer)
			shown += string(buffer[:n])
			if !asked && strings.Contains(shown, "Add fixture (https://app.example) to crew at acme.example? [y/N] ") {
				asked = true
				if _, err := terminal.WriteString(answer); err != nil {
					t.Fatal(err)
				}
			}
			if err != nil {
				break
			}
		}
		_ = command.Wait()
		if !strings.Contains(shown, "fixture at https://app.example") || !strings.Contains(shown, "Add fixture (https://app.example) to crew at acme.example? [y/N] ") || !strings.Contains(shown, want) {
			t.Fatalf("answered %q, the terminal showed %q, want %q", answer, shown, want)
		}
	}
}

// The question has the service's own words for the one version that they were
// written for, and what the app asks for all the same; for any other version,
// and where the service offers nothing, it has the app's.
func TestTheQuestionHasTheServicesWordsForTheVersionTheyWereWrittenFor(t *testing.T) {
	manifest := hookedManifest(t, "https://notes.example", "1.0.0")
	resolved, err := appmanifest.Load(manifest, nil)
	if err != nil {
		t.Fatal(err)
	}
	app := &installableApp{name: "fixture", origin: "https://notes.example", resolved: resolved, variant: &appmanifest.Variant{Digest: "sha256:" + strings.Repeat("a", 64)}}
	offered := map[string]any{"app_id": app.name, "name": "Notes", "origin": app.origin, "digest": app.variant.Digest,
		"agents_can": "Agents can read\u202e your notes.", "app_sees": "It receives which agent reads.", "purpose": "a field more"}
	status := http.StatusOK
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/apps/offered" {
			t.Errorf("asked %s", r.URL.Path)
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"apps": []any{offered}})
	}))
	t.Cleanup(service.Close)
	client, err := aweb.New(service.URL + "/api")
	if err != nil {
		t.Fatal(err)
	}
	asked := func() string {
		t.Helper()
		var question string
		person := &personSelection{Terminal: func() error { return nil }, Confirm: func(q string) (bool, error) { question = q; return true, nil }}
		if err := confirmInstall(person, "main:acme.example", app, offeredWords(offeredApps(t.Context(), client), app), grantapps.Installation{}, nil, nil); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(question, "\nRequested permissions: ") || !strings.Contains(strings.SplitN(question, "\n", 2)[0], " at https://notes.example") {
			t.Fatalf("asked %q", question)
		}
		return question
	}
	ours, theirs := "Notes at https://notes.example\nDescription from your team's service\nAgents can read your notes.\nIt receives which agent reads.\n\n", "Here's what the app says your agents can do."
	if question := asked(); !strings.HasPrefix(question, ours) || !strings.HasSuffix(question, "\nAdd Notes (https://notes.example) to main at acme.example? [y/N] ") || strings.Contains(question, theirs) {
		t.Fatalf("this version: %q", question)
	}
	for field, value := range map[string]any{"digest": "sha256:" + strings.Repeat("b", 64), "origin": "https://other.example", "app_id": "other", "app_sees": "", "agents_can": strings.Repeat("long ", 200)} {
		kept := offered[field]
		offered[field] = value
		if question := asked(); strings.Contains(question, "Description from your team") || strings.Contains(question, "Notes at") || !strings.Contains(question, theirs) {
			t.Fatalf("another %s: %q", field, question)
		}
		offered[field] = kept
	}
	offered["name"] = strings.Repeat("N", 65)
	if question := asked(); !strings.HasSuffix(question, "\nAdd fixture (https://notes.example) to main at acme.example? [y/N] ") {
		t.Fatalf("a name that is too long: %q", question)
	}
	status = http.StatusNotFound
	if question := asked(); !strings.Contains(question, theirs) {
		t.Fatalf("a service that offers nothing: %q", question)
	}
}
