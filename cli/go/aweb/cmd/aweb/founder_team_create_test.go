package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// An own-domain founder creates a second team from their founder home, and
// the same home binds it to its service and invites a person into it.
func TestFounderHomeCreatesASecondTeam(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	previous := teamServiceResolver
	teamServiceResolver = resolver
	t.Cleanup(func() { teamServiceResolver = previous })
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	t.Chdir(canonicalDir(t))
	run := func(args ...string) commandRun {
		var stdout, stderr bytes.Buffer
		exit := runCLI(append(args, "--founder-home", w.home, "--json"), &stdout, &stderr)
		return commandRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: exit}
	}
	create := func(name, domain string) commandRun {
		return run("id", "team", "create", "--name", name, "--namespace", domain)
	}

	teamID := awid.BuildTeamID(w.domain, "crew")
	created := create("crew", w.domain).answer(t, "registry_url", "status", "team_did_key", "team_id", "team_key_path")
	if created["status"] != "created" || created["team_id"] != teamID || created["registry_url"] != w.pin ||
		created["team_key_path"] != standinghome.TeamKeyPath(w.home, w.domain, "crew") {
		t.Fatalf("created %v", created)
	}
	if again := create("crew", w.domain).answer(t, "registry_url", "status", "team_did_key", "team_id", "team_key_path"); again["team_did_key"] != created["team_did_key"] {
		t.Fatalf("the same command again answered %v, want the same team key", again)
	}

	// Whoever creates a team is in it, whether or not the first run got so far.
	selection, err := personlocal.Selected()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := awconfig.HumanRecordDir(selection.Domain, selection.ID)
	if err != nil {
		t.Fatal(err)
	}
	inCrew := func() *awconfig.TeamMembership {
		t.Helper()
		teams, err := awconfig.LoadTeamStateFromIdentityHome(dir)
		if err != nil || teams.ActiveTeam != awid.BuildTeamID(w.domain, "main") {
			t.Fatalf("the founder's teams: %+v, %v", teams, err)
		}
		return teams.Membership(teamID)
	}
	member := inCrew()
	if member == nil || member.Alias != "founder" {
		t.Fatalf("the founder is not in the team they created: %+v", member)
	}
	crewKey, err := standinghome.LoadTeamKey(w.home, w.domain, "crew")
	if err != nil {
		t.Fatal(err)
	}
	registry := awid.NewAWIDRegistryClient(w.stack.RegistryHTTPClient(t), resolver)
	if err := registry.TrustRegistryOrigin(w.pin); err != nil {
		t.Fatal(err)
	}
	roster := func() []awid.RegistryCertificate {
		t.Helper()
		rows, err := registry.ListCertificates(ctx, w.pin, w.domain, "crew", false, crewKey)
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	rows := roster()
	if len(rows) != 1 {
		t.Fatalf("creating the team twice admitted the founder %d times", len(rows))
	}

	// The founder's membership of a team names the home that holds its key.
	for team, home := range map[string]string{"admin": w.home, "crew": w.home, "other": ""} {
		_, person, err := selectedExport(t.Context(), noKeychain(t, "", "", &bytes.Buffer{}), w.domain, team, "c1")
		if err != nil || person.FounderHome != home {
			t.Fatalf("%s's founder home: %+v, %v", team, person, err)
		}
	}

	if registered := run("id", "team", "register", "--team", teamID, "--service", w.stack.ServerURL); registered.exit != 0 {
		t.Fatalf("register the second team: exit %d, %s", registered.exit, registered.stdout)
	}
	set := run("id", "team", "set-server", "--team", "crew", "--namespace", w.domain, "--url", w.stack.ServerURL)
	if set.exit != 0 {
		t.Fatalf("set the second team's server: exit %d, %s", set.exit, set.stdout)
	}
	invited, err := inviteToTeam(ctx, teamInviteRequest{
		Recipient: w.person.Person.StableID, HumanDomain: w.person.Domain, Team: teamID, Name: "bob",
	}, resolver, founderTeamController(w.home, resolver))
	if err != nil {
		t.Fatalf("invite into the second team: %v", err)
	}
	if joined, err := executeTeamJoin(ctx, personTerminal(w.person), invited.Invitation, resolver); err != nil || joined.Membership != "active" || joined.TeamID != teamID {
		t.Fatalf("join the second team: %+v, %v", joined, err)
	}

	// A founder taken out of the team is not put back by creating it again.
	if err := registry.RevokeCertificate(ctx, w.pin, w.domain, "crew", rows[0].CertificateID, crewKey); err != nil {
		t.Fatal(err)
	}
	if again := create("crew", w.domain); again.exit != 0 {
		t.Fatalf("the create again: exit %d, %s", again.exit, again.stdout)
	}
	for _, row := range roster() {
		if row.MemberDIDAW == selection.ID && row.RevokedAt == "" {
			t.Fatalf("the create put a removed founder back: %+v", row)
		}
	}

	// Signed in here, the founder says only the team's name.
	noHomeSelected(t)
	atTerminal(t, nil)
	var stdout, stderr bytes.Buffer
	if exit := runCLI([]string{"id", "team", "create", "--name", "plain", "--json"}, &stdout, &stderr); exit != 0 || !strings.Contains(stdout.String(), awid.BuildTeamID(w.domain, "plain")) {
		t.Fatalf("create by name alone: exit %d, %s%s", exit, stdout.String(), stderr.String())
	}

	if refused := create("admin", w.domain); refused.exit == 0 || !strings.Contains(string(refused.stdout), "team_name_taken") {
		t.Fatalf("a second admin team: exit %d, %s", refused.exit, refused.stdout)
	}
	if _, err := os.Stat(standinghome.TeamKeyPath(w.home, w.domain, "admin")); !os.IsNotExist(err) {
		t.Fatalf("the refused create left a key: %v", err)
	}
	if refused := create("crew", "other.example"); refused.exit == 0 || !strings.Contains(string(refused.stdout), "founder_setup_conflict") {
		t.Fatalf("a team of another domain: exit %d, %s", refused.exit, refused.stdout)
	}
}

// --founder-home is the create's whole authority: beside another, or the
// hosted create, it is usage.
func TestTeamCreateFounderHomeIsItsOwnSource(t *testing.T) {
	home := canonicalDir(t)
	for name, extra := range map[string][]string{
		"--identity-home": {"--identity-home", filepath.Join(home, "standing")},
		"--registry":      {"--registry", "https://registry.example.com"},
		"--service":       {"--service", "https://service.example/api"},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			args := append([]string{"id", "team", "create", "--name", "crew", "--namespace", "acme.example",
				"--founder-home", filepath.Join(home, "founder"), "--json"}, extra...)
			if exit := runCLI(args, &stdout, &stderr); exit != 2 || !strings.Contains(stdout.String(), "--founder-home") || strings.Contains(stdout.String(), "unknown flag") {
				t.Fatalf("exit %d, stdout %s, stderr %s", exit, stdout.String(), stderr.String())
			}
		})
	}
}
