package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A person who holds their domain's key declares an agent and starts it: that
// one command makes it, asks them once to sign for it, takes it into its team
// and applies the file, on the real registry and service. What is left is what
// a start reads. The same command again does nothing, and one that was stopped
// between two steps goes on.
func TestAPersonMakesAPermanentAgentByStartingIt(t *testing.T) {
	for _, marker := range agentRuntimeMarkers {
		t.Setenv(marker, "")
	}
	org := foundOrg(t)
	ctx, resolver := t.Context(), org.stack.TXTResolver()
	owner, _ := selectedFounder(t, org.foundedWorld)
	const soul = "oats.framework/aweb-agent"
	teamID := awid.BuildTeamID(org.domain, "crew")
	org.createTeam(t, "crew")
	if err := serveTeam(ctx, teamID, org.stack.ServerURL, false, resolver, founderTeamAuthority(org.home, resolver)); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) {
		t.Helper()
		if out, err := exec.CommandContext(ctx, "git", append([]string{"-C", org.directory, "-c", "user.name=maker", "-c", "user.email=maker@example.test"}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	git("init", "-q")
	declare := func(more string, names ...string) {
		t.Helper()
		agents := ""
		if len(names) > 0 {
			agents = "    permanent-agents:\n"
		}
		for _, name := range names {
			agents += fmt.Sprintf("      %s: {soul: %s, owner: %s}\n", name, soul, owner.ID)
		}
		writeFileMode(t, filepath.Join(org.directory, "aweb-org.yaml"), fmt.Sprintf("organization: %s\nrules:\n  every-agent-answers-to-a-person: true\n  report-agents: true\nteams:\n  admin: {}\n  main: {}\n  crew:\n    souls: [%s]\n%s%s", org.domain, soul, more, agents), 0o644)
		git("add", "aweb-org.yaml")
	}
	commit := func() { t.Helper(); git("commit", "-q", "-m", "declare") }

	asked, yes, present, question := 0, true, true, ""
	maker := permanentAgentMaker{resolver: resolver, person: func() *personSelection {
		if !present {
			return nil
		}
		person := noKeychain(t, owner.ID, owner.Domain, &bytes.Buffer{})
		person.Terminal = func() error { return nil }
		person.Confirm = func(q string) (bool, error) { asked, question = asked+1, q; return yes, nil }
		return person
	}}
	start := func(name string) (string, error) {
		t.Helper()
		definition, problems, err := readOrgDefinition(ctx)
		if err != nil || len(problems) > 0 {
			t.Fatalf("read the file: %v, %v", problems, err)
		}
		var out bytes.Buffer
		maker.out = &out
		for _, team := range definition.Teams {
			for _, agent := range team.PermanentAgents {
				if agent.Name == name {
					err := maker.make(ctx, definition, team, agent)
					return out.String(), err
				}
			}
		}
		t.Fatalf("the file declares no %s", name)
		return "", nil
	}
	startable := func(name string) permanentRunBinding {
		t.Helper()
		actor := permanentRunOwner{resolver: resolver, actorDID: owner.ID, lookup: func(did, team string) (permanentResidentSelection, error) {
			home, err := keptResidentHome(did)
			if err != nil {
				return permanentResidentSelection{}, err
			}
			member, err := openOwnerStanding(ctx, owner, resolver)
			if err != nil {
				return permanentResidentSelection{}, err
			}
			signed, err := standinghome.LoadSignedService(home, team)
			if err != nil {
				return permanentResidentSelection{}, err
			}
			certificate, err := member(ctx, signed)
			return permanentResidentSelection{Home: home, OwnerDID: owner.ID, OwnerCertificate: certificate}, err
		}}
		binding, err := actor.prepare(ctx, permanentRunDeclaration{Organization: org.domain, TeamID: teamID, Name: name, Soul: soul, OwnerDID: owner.ID})
		if err != nil {
			t.Fatalf("a start of %s: %v", name, err)
		}
		return binding
	}

	// The team is there, and the file as org create wrote it was never applied
	// from a commit: it still says that teams see the agents' reports.
	declare("")
	if applied, err := org.apply(t, org.home); err != nil {
		t.Fatalf("apply the team: %q, %v", applied, err)
	}

	// Nobody there to sign, and then a no: said so, and nothing is applied.
	declare("", "librarian")
	present = false
	if _, err := start("librarian"); refusalCode(err) != "permanent_agent_not_made" || !strings.Contains(err.Error(), "at your own terminal") {
		t.Fatalf("with nobody at a terminal: %v", err)
	}
	present, yes = true, false
	if _, err := start("librarian"); refusalCode(err) != "permanent_agent_not_made" || question != "Make "+org.domain+"/librarian your permanent agent? You are responsible for what it does. [y/N] " {
		t.Fatalf("after a no: %v, asked %q", err, question)
	}
	if root, err := awconfig.PathInUserState("permanent-agents", "homes", org.domain, "librarian"); err != nil {
		t.Fatal(err)
	} else if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Fatalf("a no left something at %s: %v", root, err)
	}
	// A yes: it goes on, to the first thing that only a person can do.
	yes = true
	if _, err := start("librarian"); refusalCode(err) != "permanent_delivery_mismatch" || !strings.Contains(err.Error(), "aweb org set-delivery-origin --domain "+org.domain) {
		t.Fatalf("a domain whose mail goes nowhere: %v", err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	set := exec.CommandContext(ctx, self, "org", "set-delivery-origin", "--domain", org.domain, "--origin", strings.TrimSuffix(org.stack.ServerURL, "/api"), "--founder-home", org.home)
	set.Dir, set.Env = org.directory, append(callerEnvironment(), clientZoneEnv+"="+org.stack.zoneAddress())
	if out, err := set.CombinedOutput(); err != nil {
		t.Fatalf("set the delivery origin: %v %s", err, out)
	}
	if _, err := start("librarian"); refusalCode(err) != "definition_not_committed" {
		t.Fatalf("a file that is not committed: %v", err)
	}
	commit()
	yes = false
	if _, err := start("librarian"); refusalCode(err) != "definition_not_applied" || !strings.Contains(question, "report-agents") || !strings.Contains(question, "souls") {
		t.Fatalf("a no to what else the file changes: %v, asked %q", err, question)
	}
	yes, asked = true, 0
	said, err := start("librarian")
	if err != nil || asked != 1 || !strings.Contains(question, "Apply aweb-org.yaml with these changes?") {
		t.Fatalf("make the agent: %q, %v, asked %d times: %q", said, err, asked, question)
	}
	made := startable("librarian")
	if again, err := start("librarian"); err != nil || again != "" || asked != 1 {
		t.Fatalf("the same command again: %q, %v, asked %d times", again, err, asked)
	}
	if home, err := keptResidentHome(made.ResidentDID); err != nil || !strings.HasSuffix(home.Root, filepath.Join("permanent-agents", "homes", org.domain, "librarian")) {
		t.Fatalf("its home: %+v, %v", home, err)
	}

	// Stopped after the team's certificate was registered and before the
	// agent had it: the next run fetches that one.
	declare("", "librarian", "scribe")
	commit()
	root, err := awconfig.PathInUserState("permanent-agents", "homes", org.domain, "scribe")
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := standinghome.Resolve("", &root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeIDCreate(ctx, fresh, idCreateRequest{Name: "scribe", Domain: org.domain, FounderHome: org.home, Resolver: resolver}); err != nil {
		t.Fatal(err)
	}
	created := resolvedHome(t, root)
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(root, "identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := personSignsFor(ctx, created, identity.StableID, identity.DID, maker.person(), "Sign?", resolver); err != nil {
		t.Fatal(err)
	}
	// An agent's session never takes it in with the founder's key.
	t.Setenv(agentRuntimeMarkers[0], "1")
	if _, err := start("scribe"); refusalCode(err) != "permanent_agent_not_admitted" {
		t.Fatalf("in an agent's session: %v", err)
	}
	t.Setenv(agentRuntimeMarkers[0], "")
	if _, err := addTeamMember(ctx, teamAddMemberRequest{Team: "crew", Namespace: org.domain, Member: org.domain + "/scribe"}, resolver, founderTeamController(org.home, resolver)); err != nil {
		t.Fatal(err)
	}
	asked = 0
	if said, err := start("scribe"); err != nil || asked != 0 {
		t.Fatalf("go on after a stop: %q, %v", said, err)
	}
	startable("scribe")

	// The file changes more than the agent, and nobody is there to ask.
	declare("    machines: {build-1: {}}\n", "librarian", "scribe", "reader")
	commit()
	if _, err := start("reader"); err != nil || !strings.Contains(question, "build-1") {
		t.Fatalf("a yes to what else the file changes: %v, asked %q", err, question)
	}
	declare("    machines: {build-1: {}, build-2: {}}\n", "librarian", "scribe", "reader")
	commit()
	present = false
	if _, err := start("reader"); refusalCode(err) != "definition_not_applied" || !strings.Contains(err.Error(), "build-2") || !strings.Contains(err.Error(), "aweb org apply") {
		t.Fatalf("a file that changes more: %v", err)
	}
	// It changes nothing but an agent that is in its team: an agent's session does not apply that either.
	declare("    machines: {build-1: {}}\n", "librarian", "scribe")
	commit()
	if said, err := org.applyAsking(t, org.home, func(string) (bool, error) { return true, nil }); err != nil {
		t.Fatalf("take the reader out of the record: %q, %v", said, err)
	}
	declare("    machines: {build-1: {}}\n", "librarian", "scribe", "reader")
	commit()
	t.Setenv(agentRuntimeMarkers[0], "1")
	if _, err := start("reader"); refusalCode(err) != "definition_not_applied" || !strings.Contains(err.Error(), "aweb org apply at your own terminal") {
		t.Fatalf("applied in an agent's session: %v", err)
	}
	t.Setenv(agentRuntimeMarkers[0], "")
	if said, err := start("reader"); err != nil || !strings.Contains(said, "Applied aweb-org.yaml") {
		t.Fatalf("applied outside of it: %q, %v", said, err)
	}

	// The name is an agent's that was made elsewhere, and is not this team's.
	elsewhere, err := executeIDCreate(ctx, freshHome(t), idCreateRequest{Name: "poet", Domain: org.domain, FounderHome: org.home, Resolver: resolver})
	if err != nil {
		t.Fatalf("an agent made elsewhere: %+v, %v", elsewhere, err)
	}
	declare("", "librarian", "scribe", "reader", "poet")
	if _, err := start("poet"); refusalCode(err) != "permanent_agent_name_taken" {
		t.Fatalf("a name that is taken: %v", err)
	}
}
