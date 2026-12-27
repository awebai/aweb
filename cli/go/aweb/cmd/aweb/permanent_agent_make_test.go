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
	"github.com/spf13/cobra"
)

// makerWorld is a founded organisation with a served team crew, and a person
// who makes permanent agents of it: each test asks the registry a part of what
// one caller may ask.
type makerWorld struct {
	org       foundedOrg
	maker     permanentAgentMaker
	declare   func(more string, names ...string)
	commit    func()
	start     func(name string) (string, error)
	startable func(name string) permanentRunBinding
	// What the person is asked, how often, and what they answer.
	asked        int
	question     string
	yes, present bool
	whileReading func(question string)
}

func newMakerWorld(t *testing.T) *makerWorld {
	t.Helper()
	for _, marker := range agentRuntimeMarkers {
		t.Setenv(marker, "")
	}
	org := foundOrg(t)
	w := &makerWorld{org: org, yes: true, present: true, whileReading: func(string) {}}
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

	maker := permanentAgentMaker{resolver: resolver, person: func() *personSelection {
		if !w.present {
			return nil
		}
		person := noKeychain(t, owner.ID, owner.Domain, &bytes.Buffer{})
		person.Terminal = func() error { return nil }
		person.Confirm = func(q string) (bool, error) { w.asked, w.question = w.asked+1, q; w.whileReading(q); return w.yes, nil }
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
	w.maker, w.declare, w.commit, w.start, w.startable = maker, declare, commit, start, startable
	return w
}

// deliverHere has mail for the organisation's addresses reach its service, by
// the command that a start names.
func deliverHere(t *testing.T, org foundedOrg) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	set := exec.CommandContext(t.Context(), self, "org", "set-delivery-origin", "--domain", org.domain, "--origin", strings.TrimSuffix(org.stack.ServerURL, "/api"), "--founder-home", org.home)
	set.Dir, set.Env = org.directory, append(callerEnvironment(), clientZoneEnv+"="+org.stack.zoneAddress())
	if out, err := set.CombinedOutput(); err != nil {
		t.Fatalf("set the delivery origin: %v %s", err, out)
	}
}

// A person who holds their domain's key declares an agent and starts it: that
// one command makes it, asks them once to sign for it, takes it into its team
// and applies the file, on the real registry and service. What is left is what
// a start reads. The same command again does nothing, and one that was stopped
// between two steps goes on.
func TestAPersonMakesAPermanentAgentByStartingIt(t *testing.T) {
	w := newMakerWorld(t)
	org, declare, commit, start := w.org, w.declare, w.commit, w.start
	ctx, resolver := t.Context(), org.stack.TXTResolver()
	// The team is there, and the file as org create wrote it was never applied
	// from a commit: it still says that teams see the agents' reports.
	declare("")
	if applied, err := org.apply(t, org.home); err != nil {
		t.Fatalf("apply the team: %q, %v", applied, err)
	}

	// Nobody there to sign, and then a no: said so, and nothing is applied.
	declare("", "librarian")
	w.present = false
	if _, err := start("librarian"); refusalCode(err) != "permanent_agent_not_made" || !strings.Contains(err.Error(), "at your own terminal") {
		t.Fatalf("with nobody at a terminal: %v", err)
	}
	w.present, w.yes = true, false
	if _, err := start("librarian"); refusalCode(err) != "permanent_agent_not_made" || w.question != "Make "+org.domain+"/librarian your permanent agent? You are responsible for what it does. [y/N] " {
		t.Fatalf("after a no: %v, asked %q", err, w.question)
	}
	if root, err := awconfig.PathInUserState("permanent-agents", "homes", org.domain, "librarian"); err != nil {
		t.Fatal(err)
	} else if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Fatalf("a no left something at %s: %v", root, err)
	}
	// A yes: it goes on, to the first thing that only a person can do.
	w.yes = true
	if _, err := start("librarian"); refusalCode(err) != "permanent_delivery_mismatch" || !strings.Contains(err.Error(), "aweb org set-delivery-origin --domain "+org.domain) {
		t.Fatalf("a domain whose mail goes nowhere: %v", err)
	}
	deliverHere(t, org)
	if _, err := start("librarian"); refusalCode(err) != "definition_not_committed" {
		t.Fatalf("a file that is not committed: %v", err)
	}
	commit()
	w.yes = false
	if _, err := start("librarian"); refusalCode(err) != "definition_not_applied" || !strings.Contains(w.question, "report-agents") {
		t.Fatalf("a no to what else the file changes: %v, asked %q", err, w.question)
	}
	w.yes, w.asked = true, 0
	said, err := start("librarian")
	if err != nil || w.asked != 1 || !strings.Contains(w.question, "Apply aweb-org.yaml with these changes?") {
		t.Fatalf("make the agent: %q, %v, asked %d times: %q", said, err, w.asked, w.question)
	}
	made := w.startable("librarian")
	if again, err := start("librarian"); err != nil || again != "" || w.asked != 1 {
		t.Fatalf("the same command again: %q, %v, asked %d times", again, err, w.asked)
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
	if err := personSignsFor(ctx, created, identity.StableID, identity.DID, w.maker.person(), "Sign?", resolver); err != nil {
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
	w.asked = 0
	if said, err := start("scribe"); err != nil || w.asked != 0 {
		t.Fatalf("go on after a stop: %q, %v", said, err)
	}
	w.startable("scribe")
}

// Whatever else the file changes is shown before the person's yes, and only
// what was shown is signed.
func TestMakingAPermanentAgentSignsWhatWasShown(t *testing.T) {
	w := newMakerWorld(t)
	org, declare, commit, start := w.org, w.declare, w.commit, w.start
	ctx, resolver := t.Context(), org.stack.TXTResolver()
	declare("", "librarian")
	commit()
	if _, err := start("librarian"); refusalCode(err) != "permanent_delivery_mismatch" {
		t.Fatalf("before the delivery is set: %v", err)
	}
	deliverHere(t, org)
	if _, err := start("librarian"); err != nil {
		t.Fatal(err)
	}

	// The file changes more than the agent.
	declare("    machines: {build-1: {}}\n", "librarian", "reader")
	commit()
	if _, err := start("reader"); err != nil || !strings.Contains(w.question, "build-1") {
		t.Fatalf("a yes to what else the file changes: %v, asked %q", err, w.question)
	}
	// An agent that is applied is not held up by what else waits.
	automation := func(at string) string {
		return fmt.Sprintf("    machines: {build-1: {}}\n    automations:\n      nightly: {permanent-agent: librarian, runs: build-1, schedule: \"%s\"}\n", at)
	}
	declare(automation("0 3 * * *"), "librarian", "reader")
	commit()
	w.asked = 0
	if _, err := start("reader"); err != nil || w.asked != 0 {
		t.Fatalf("an applied agent beside a change that waits: %v, asked %d times", err, w.asked)
	}
	// With a new agent the automation, which no record holds, is shown first.
	declare(automation("0 3 * * *"), "librarian", "reader", "singer")
	commit()
	if _, err := start("singer"); err != nil || !strings.Contains(w.question, "add automation nightly to team crew: librarian is given its work on the schedule \"0 3 * * *\", on computer build-1; responsible: you\n") {
		t.Fatalf("an automation in the file: %v, asked %q", err, w.question)
	}
	// A commit that is made while the person reads is not signed unseen.
	declare(automation("0 4 * * *"), "librarian", "reader", "singer", "dancer")
	commit()
	applied := org.published(t)["definition_commit"]
	w.whileReading = func(question string) {
		if strings.Contains(question, "Apply aweb-org.yaml") {
			declare(automation("0 5 * * *"), "librarian", "reader", "singer", "dancer")
			commit()
		}
	}
	if _, err := start("dancer"); refusalCode(err) != "definition_changed" || !strings.Contains(err.Error(), "dancer joined crew") || org.published(t)["definition_commit"] != applied {
		t.Fatalf("a commit during the question: %v, applied %v", err, org.published(t)["definition_commit"])
	}
	w.whileReading = func(string) {}
	if _, err := start("dancer"); err != nil || !strings.Contains(w.question, "0 5 * * *") {
		t.Fatalf("the same command after it: %v, asked %q", err, w.question)
	}
	// It changes nothing but an agent that is in its team: an agent's session does not apply that either.
	declare("    machines: {build-1: {}}\n", "librarian")
	commit()
	if said, err := org.applyAsking(t, org.home, func(string) (bool, error) { return true, nil }); err != nil {
		t.Fatalf("take the reader out of the record: %q, %v", said, err)
	}
	declare("    machines: {build-1: {}}\n", "librarian", "reader")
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
	declare(automation("0 5 * * *"), "librarian", "reader", "singer", "dancer", "poet")
	if _, err := start("poet"); refusalCode(err) != "permanent_agent_name_taken" {
		t.Fatalf("a name that is taken: %v", err)
	}
}

// What `aweb spawn ... --permanent` is given decides whether anything is made:
// only words that the framework accepts, for an agent of the person in use.
func TestOnlyAStartThatCanBeMakesAPermanentAgent(t *testing.T) {
	for _, marker := range agentRuntimeMarkers {
		t.Setenv(marker, "")
	}
	org := foundOrg(t)
	owner, _ := selectedFounder(t, org.foundedWorld)
	previous := teamServiceResolver
	teamServiceResolver = org.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previous })
	file := func(owner string) {
		writeFileMode(t, "aweb-org.yaml", fmt.Sprintf("organization: %s\nteams:\n  admin: {}\n  main:\n    souls: [reviewer, other]\n    permanent-agents: {librarian: {soul: reviewer, owner: %s}}\n  second: {souls: [reviewer]}\n", org.domain, owner), 0o644)
	}
	// Nobody is at a terminal here, so a start that is taken up ends there.
	const takenUp = "permanent_agent_not_made"
	file(owner.ID)
	for args, want := range map[string]string{
		"reviewer --team main --permanent librarian":                    takenUp,
		"reviewer --team=main --permanent=librarian --harness codex":    takenUp,
		"reviewer --team main:" + org.domain + " --permanent librarian": takenUp,
		"reviewer --team=main:" + org.domain + " --permanent=librarian": takenUp,
		"reviewer --team main:elsewhere.test --permanent librarian":     "",
		"reviewer --team main --permanent librarian --preview":          "",
		"reviewer --team main --permanent librarian --help":             "",
		"reviewer --team main --permanent librarian --no-launch":        "",
		"reviewer --team main --permanent librarian --name other":       "",
		"reviewer --team main --permanent librarian --harness none":     "",
		"reviewer --team main --permanent librarian --unknown":          "",
		"reviewer --team main --permanent librarian --base":             "",
		"other --team main --permanent librarian":                       "",
		"reviewer --team second --permanent librarian":                  "permanent_agent_name_taken",
		"reviewer --team admin --permanent librarian":                   "",
		"reviewer --team main --permanent nobody":                       "permanent_agent_not_declared",
	} {
		err := makeDeclaredPermanentAgent(newSpawnTestCommand(t), strings.Fields(args))
		if want == "" && err != nil || want != "" && refusalCode(err) != want {
			t.Errorf("aweb spawn %s: %v, want %q", args, err, want)
		}
	}
	// An agent's session gets its person's command, for a missing entry too.
	t.Setenv(agentRuntimeMarkers[0], "1")
	for _, name := range []string{"librarian", "nobody"} {
		err := makeDeclaredPermanentAgent(newSpawnTestCommand(t), []string{"reviewer", "--team", "main", "--permanent", name, "count the oats"})
		if refusalCode(err) != "person_required" || !strings.HasSuffix(err.Error(), "\n  aweb spawn reviewer --team main --permanent "+name+" 'count the oats'") {
			t.Errorf("in an agent's session: %v", err)
		}
	}
	t.Setenv(agentRuntimeMarkers[0], "")
	// From a folder below, and back; a mistake in the file is said with its line.
	below := filepath.Join(org.directory, "docs", "drafts")
	if err := os.MkdirAll(below, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(below)
	if err := makeDeclaredPermanentAgent(newSpawnTestCommand(t), strings.Fields("reviewer --team main --permanent librarian")); refusalCode(err) != takenUp {
		t.Errorf("from a folder below: %v", err)
	}
	if now, err := os.Getwd(); err != nil || canonicalPath(t, now) != canonicalPath(t, below) {
		t.Errorf("it left the person in %s, %v", now, err)
	}
	t.Chdir(org.directory)
	writeFileMode(t, "aweb-org.yaml", "organization: "+org.domain+"\nteams:\n  admin: {}\n  main: {soul: [reviewer]}\n", 0o644)
	var said bytes.Buffer
	mistaken := newSpawnTestCommand(t)
	mistaken.SetErr(&said)
	if err := makeDeclaredPermanentAgent(mistaken, strings.Fields("reviewer --team main --permanent librarian")); err == nil || !strings.HasPrefix(said.String(), "aweb-org.yaml:4  soul is not a field here.") {
		t.Errorf("a mistake in the file: %v, said %q", err, said.String())
	}
	file("did:aw:36BhQPTiSs6zPR3yMoBoPQ5zJQXL")
	if err := makeDeclaredPermanentAgent(newSpawnTestCommand(t), strings.Fields("reviewer --team main --permanent librarian")); refusalCode(err) != "permanent_agent_other_owner" {
		t.Errorf("somebody else's agent: %v", err)
	}
	if homes, err := awconfig.PathInUserState("permanent-agents"); err != nil {
		t.Fatal(err)
	} else if _, err := os.Lstat(homes); !os.IsNotExist(err) {
		t.Errorf("something was made in %s: %v", homes, err)
	}
}

func canonicalPath(t *testing.T, path string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

func newSpawnTestCommand(t *testing.T) *cobra.Command {
	t.Helper()
	cmd := newFrameworkCommand("spawn")
	cmd.SetContext(t.Context())
	return cmd
}
