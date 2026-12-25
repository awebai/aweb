package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// lostWorld is a person who founded nothing, with a computer in a team of
// somebody else's and an agent started on it, asked about on another computer.
func lostWorld(t *testing.T, ctx context.Context) (w personTeamWorld, computerID string, person *personSelection) {
	t.Helper()
	w = newPersonTeamWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()
	prompts := 0
	person = w.atTerminal(&prompts, &bytes.Buffer{})
	if _, err := executePersonInstallCert(ctx, person, w.op.domain, "crew", w.certificateID, w.op.pin(t), false, resolver); err != nil {
		t.Fatalf("install the person's certificate: %v", err)
	}
	computer, computerID, _ := admittedMachine(t, ctx, w)
	joined(t, ctx, w.op, w.person.seatUnderMachine(t, ctx, computer, computerID), "helper")
	return w, computerID, person
}

func answering(yes bool, asked *string) awid.ConfirmPrompt {
	return func(question string) (bool, error) { *asked = question; return yes, nil }
}

func statuses(agents []endedAgent) string {
	var all []string
	for _, agent := range agents {
		all = append(all, agent.Name+"="+agent.Status)
	}
	return strings.Join(all, ",")
}

// A person who founded nothing ends a computer of theirs from another one.
// They hold no key of the team, so its agents are named with what removes
// them; and once it does, the command run again has nothing left to say.
func TestAPersonEndsALostComputer(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
	defer cancel()
	w, computerID, person := lostWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()
	asked := ""

	if out, err := executeMachineEnd(ctx, person, answering(false, &asked), computerID, resolver); err == nil || out.Status != "" {
		t.Fatalf("a no removed it: %+v, %v", out, err)
	}
	for _, want := range []string{computerID, "laptop in " + w.op.teamID, "helper in " + w.op.teamID, "cannot be undone"} {
		if !strings.Contains(asked, want) {
			t.Fatalf("the question does not say %q: %s", want, asked)
		}
	}

	out, err := executeMachineEnd(ctx, person, answering(true, &asked), computerID, resolver)
	if err != nil || out.Status != "removed" || out.Revoked == "" || len(out.Agents) != 2 {
		t.Fatalf("end the computer: %+v, %v", out, err)
	}
	text := out.lines()
	for _, agent := range out.Agents {
		if agent.Status != agentNotRemoved || agent.CertificateID == "" {
			t.Fatalf("an agent this person cannot remove: %+v", agent)
		}
		if want := "aweb id team remove-member --team crew --namespace " + w.op.domain + " --cert-id " + agent.CertificateID; !strings.Contains(text, want) {
			t.Fatalf("the answer does not name %q:\n%s", want, text)
		}
	}
	if !strings.Contains(text, "NOT removed") || !strings.Contains(text, "aweb id team members --team-id "+w.op.teamID) {
		t.Fatalf("the answer:\n%s", text)
	}

	// Another agent that is asked about after the end: nothing changes twice.
	again, err := executeMachineEnd(ctx, person, answering(true, &asked), computerID, resolver)
	if err != nil || again.Revoked != out.Revoked {
		t.Fatalf("a second run: %+v, %v", again, err)
	}
}

// Nobody ends what they did not issue: another person's computer, a person,
// an ID that is not registered. Nobody is asked, and nothing is signed.
func TestAPersonEndsOnlyAComputerTheyAdded(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
	defer cancel()
	w, _, person := lostWorld(t, ctx)
	asked := ""
	for _, id := range []string{w.person.Person.StableID, "did:aw:2CiZ88hVBMYfqVEaYMrqHnV7fVDs"} {
		_, err := executeMachineEnd(ctx, person, answering(true, &asked), id, w.op.stack.TXTResolver())
		if err == nil || refusalCode(err) != "not_your_computer" || asked != "" {
			t.Fatalf("%s: %v (asked %q)", id, err, asked)
		}
	}
	if _, err := executeMachineEnd(ctx, person, answering(true, &asked), "no-such-computer", w.op.stack.TXTResolver()); refusalCode(err) != "computer_not_found" {
		t.Fatalf("an unknown name: %v", err)
	}
}

func TestAComputerIsFoundByItsNameOnlyWhenOneHasIt(t *testing.T) {
	read := ownAgentsRead{agents: []awid.OwnAgent{
		{TeamID: "crew:acme.com", Computer: "did:aw:one", Hostname: "Laptop", LastSeen: "2026-12-20T10:00:00Z"},
		{TeamID: "main:acme.com", Computer: "did:aw:one", Hostname: "laptop", LastSeen: "2026-12-21T10:00:00Z"},
		{TeamID: "crew:acme.com", Computer: "did:aw:two", Hostname: "desk"},
		{TeamID: "crew:acme.com", Computer: "did:aw:three", Hostname: "desk"},
		{TeamID: "crew:acme.com", Hostname: "shown-nothing"},
	}}
	if id, err := computerNamed("laptop", read); err != nil || id != "did:aw:one" {
		t.Fatalf("one computer: %q, %v", id, err)
	}
	if _, err := computerNamed("shown-nothing", read); refusalCode(err) != "computer_not_found" {
		t.Fatalf("a name no known computer has: %v", err)
	}
	_, err := computerNamed("desk", read)
	if refusalCode(err) != "computer_ambiguous" || !strings.Contains(err.Error(), "did:aw:two") || !strings.Contains(err.Error(), "did:aw:three, last seen never, in crew:acme.com") {
		t.Fatalf("two computers: %v", err)
	}
}

// A founder ends a lost computer: its agents are out of every team of the
// organisation, the one made since the founding and never connected to
// included, before the computer's ID is ended. An agent that never showed its
// chain cannot be known to be theirs: it stays, and the answer says so.
func TestAFounderTakesALostComputersAgentsOutOfEveryTeam(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver, base := w.stack.TXTResolver(), w.stack.ServerURL
	founder, admin, _ := w.mailing(t, ctx)
	crew := awid.BuildTeamID(w.domain, "crew")
	if _, err := createTeam(ctx, idTeamCreateRequest{Name: "crew", Namespace: w.domain, Resolver: resolver}, founderTeamCreator(w.home, resolver)); err != nil {
		t.Fatalf("make a third team: %v", err)
	}
	authority := founderTeamAuthority(w.home, resolver)
	if _, err := registerTeamWithService(ctx, crew, base, resolver, authority); err != nil {
		t.Fatalf("register crew: %v", err)
	}
	if _, err := setTeamServer(ctx, "crew", w.domain, base, resolver, authority); err != nil {
		t.Fatalf("name crew's server: %v", err)
	}
	computer, computerID := selectedPersonsMachine(t, ctx, resolver, w.pin, founder.ID, founder.Domain)
	person := personWorld{Stack: realStack{RegistryURL: w.pin}, Domain: founder.Domain, Resolver: resolver}
	admitted := func(home standinghome.Home, team, name string) string {
		t.Helper()
		added, err := addTeamMember(ctx, teamAddMemberRequest{Team: team, Namespace: w.domain, DID: didKeyOfHome(t, home), Name: name, Local: true}, resolver, founderTeamController(w.home, resolver))
		if err != nil {
			t.Fatalf("admit %s: %v", name, err)
		}
		if _, err := executeTeamFetchCert(ctx, home, w.domain, team, added.CertificateID, false, resolver); err != nil {
			t.Fatalf("install %s's certificate: %v", name, err)
		}
		if _, err := executeWorkspaceConnect(ctx, home, base, awid.BuildTeamID(w.domain, team), resolver); err != nil {
			t.Fatalf("connect %s: %v", name, err)
		}
		return added.CertificateID
	}
	inAdmin := admitted(person.seatUnderMachine(t, ctx, computer, computerID), "admin", "helper")
	inCrew := admitted(person.seatUnderMachine(t, ctx, computer, computerID), "crew", "builder")
	hidden := person.seatUnderMachine(t, ctx, computer, computerID)
	if err := os.Remove(filepath.Join(hidden.Root, standinghome.InstalledChainFile)); err != nil {
		t.Fatal(err)
	}
	silent := admitted(resolvedHome(t, hidden.Root), "crew", "silent")

	// One more comes in while the question waits for its answer.
	late := person.seatUnderMachine(t, ctx, computer, computerID)
	lateCertificate := ""
	yes := func(string) (bool, error) { lateCertificate = admitted(late, "crew", "late"); return true, nil }
	out, err := executeMachineEnd(ctx, noKeychain(t, founder.ID, founder.Domain, &bytes.Buffer{}), yes, computerID, resolver)
	if err != nil || out.Revoked == "" || !out.FounderKeys {
		t.Fatalf("end the computer: %+v, %v", out, err)
	}
	if got := statuses(out.Agents); got != "helper=revoked,builder=revoked,late=revoked" && got != "builder=revoked,helper=revoked,late=revoked" {
		t.Fatalf("its agents: %s", got)
	}
	// main has no server here, so nobody can say who is in it: it is named.
	if len(out.NotRead) != 1 || out.NotRead[0].TeamID != awid.BuildTeamID(w.domain, "main") {
		t.Fatalf("the teams not read: %+v", out.NotRead)
	}
	registry, err := registrysel.Client(resolver, w.pin)
	if err != nil {
		t.Fatal(err)
	}
	for certificate, want := range map[string]string{inAdmin: "revoked", inCrew: "revoked", lateCertificate: "revoked", silent: "active"} {
		team := "crew"
		if certificate == inAdmin {
			team = "admin"
		}
		status, err := registry.GetTeamCertificateStatus(ctx, w.pin, w.domain, team, certificate)
		if err != nil || status.Status != want {
			t.Fatalf("%s in %s: %+v, %v; want %s", certificate, team, status, err, want)
		}
	}
	text := out.lines()
	for _, want := range []string{"--team-id " + admin, "--team-id " + crew, "may be missing", "your organization's keys"} {
		if !strings.Contains(text, want) {
			t.Fatalf("the answer does not say %q:\n%s", want, text)
		}
	}
}

// After a theft an agent's name, its host name and what its server says are the
// thief's words. None can rewrite what the person reads before they answer, or
// put a command of its own into the one they are told to run.
func TestALostComputersWordsCannotDriveTheTerminal(t *testing.T) {
	evil := "x\x1b[2J\r\u202e\nRemove nothing? [y/N] "
	agent := endedAgent{TeamID: "crew:acme.com", Name: evil, CertificateID: "c1; rm -rf ~", Status: agentNotRemoved, Reason: evil}
	agent.Remove = removeMemberCommand(agent)
	out := machineEndOutput{
		ID: "did:aw:one", Name: evil, Agents: []endedAgent{agent}, Unknown: []endedAgent{agent},
		Direct:  []issuedID{{ID: "did:aw:two$(id)", Names: []string{evil}}},
		NotRead: []unreadTeam{{TeamID: "main:acme.com", Reason: evil}}, teams: []string{"crew:acme.com"},
	}
	_, ambiguous := computerNamed("desk", ownAgentsRead{agents: []awid.OwnAgent{
		{TeamID: evil, Computer: "did:aw:one", Hostname: "desk"}, {TeamID: "crew:acme.com", Computer: "did:aw:two", Hostname: "desk"},
	}})
	for what, text := range map[string]string{"question": out.question(), "answer": out.lines(), "names": ambiguous.Error()} {
		if strings.ContainsAny(text, "\x1b\r\u202e") || strings.Contains(text, "\nRemove nothing?") {
			t.Errorf("the %s lets a name drive the terminal: %q", what, text)
		}
		if !strings.Contains(text, "did:aw:one") {
			t.Errorf("the %s does not show the ID: %q", what, text)
		}
	}
	if text := out.lines(); !strings.Contains(text, `--cert-id 'c1; rm -rf ~'`) || !strings.Contains(text, `aweb machine remove 'did:aw:two$(id)'`) {
		t.Errorf("a command holds a server's words unquoted:\n%s", text)
	}
}
