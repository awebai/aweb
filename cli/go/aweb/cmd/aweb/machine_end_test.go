package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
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

	if out, err := executeMachineEnd(ctx, person, answering(false, &asked), computerID, nil, resolver); err == nil || out.Status != "" {
		t.Fatalf("a no removed it: %+v, %v", out, err)
	}
	for _, want := range []string{computerID, "laptop in " + w.op.teamID, "helper in " + w.op.teamID, "cannot be undone"} {
		if !strings.Contains(asked, want) {
			t.Fatalf("the question does not say %q: %s", want, asked)
		}
	}

	out, err := executeMachineEnd(ctx, person, answering(true, &asked), computerID, nil, resolver)
	if err != nil || out.Status != removalPartial || out.Revoked == "" || len(out.Agents) != 2 {
		t.Fatalf("end the computer: %+v, %v", out, err)
	}
	text := out.lines()
	for _, agent := range out.Agents {
		if agent.Status != agentNotRemoved || agent.CertificateID == "" {
			t.Fatalf("an agent this person cannot remove: %+v", agent)
		}
		if !strings.Contains(agent.Reason, w.op.teamID+": only whoever holds its key") {
			t.Fatalf("why it is not removed: %+v", agent)
		}
		if want := "aweb id team remove-member --team crew --namespace " + w.op.domain + " --cert-id " + agent.CertificateID; !strings.Contains(text, want) {
			t.Fatalf("the answer does not name %q:\n%s", want, text)
		}
	}
	if !strings.Contains(text, "NOT removed") || !strings.Contains(text, "aweb id team members --team-id "+w.op.teamID) {
		t.Fatalf("the answer:\n%s", text)
	}

	// Another agent that is asked about after the end: nothing changes twice.
	again, err := executeMachineEnd(ctx, person, answering(true, &asked), computerID, nil, resolver)
	if err != nil || len(again.NotRead) != 0 || again.Revoked != out.Revoked {
		t.Fatalf("a second run: %+v, %v", again, err)
	}

	// Only a look that read every team shows that nobody came in.
	last := machineEndOutput{ID: computerID, elsewhere: map[membershipKey]bool{}}
	if err := last.lookAgain(ctx, person, failingTXTResolver{}); err != nil || len(last.NotRead) != 1 || !last.unfinished() {
		t.Fatalf("a last look that read nothing: %+v, %v", last, err)
	}
}

// A service names the agents that it let in from the computer: one that never
// connected is on no server's list. The service stands in for the hosted one,
// whose route this client is written against.
func TestAServiceNamesTheAgentsItLetInFromAComputer(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
	defer cancel()
	w, computerID, person := lostWorld(t, ctx)
	status, answer := http.StatusOK, `{"agents":[
		{"team_id":"crew:guest.test","name":"known","certificate_id":"c1","state":"admitted"},
		{"team_id":"crew:guest.test","name":"kept back","certificate_id":"c2","state":"admitted"},
		{"team_id":"crew:guest.test","name":"coming","certificate_id":"c3","state":"pending"},
		{"team_id":"crew:guest.test","name":"gone","certificate_id":"c4","state":"left"},
		{"team_id":"`+w.op.teamID+`","name":"not its team","certificate_id":"c5","state":"admitted"}],
		"unrecorded":[
		{"team_id":"crew:guest.test","name":"older","certificate_id":"c6","state":"admitted"},
		{"team_id":"crew:guest.test","name":"other old","certificate_id":"c7","state":"admitted"},
		{"team_id":"crew:guest.test","name":"at another computer","certificate_id":"c8","state":"admitted"},
		{"team_id":"crew:guest.test","name":"on its way out","certificate_id":"c9","state":"leaving"},
		{"team_id":"crew:guest.test","name":"clerk","certificate_id":null,"state":"invited","did_aw":"did:aw:clerk","invited_at":"2026-12-27T09:00:00Z"},
		{"team_id":"crew:guest.test","name":"desk","certificate_id":null,"state":"invited","did_aw":"did:aw:here"},
		{"team_id":"crew:guest.test","name":"nobody","certificate_id":null,"state":"invited"},
		{"team_id":"`+w.op.teamID+`","name":"not its team","certificate_id":null,"state":"invited","did_aw":"did:aw:other"}]}`
	service := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/api/v1/spawn/computer-removals" || string(body) != `{"computer_id":"`+computerID+`"}` {
			t.Errorf("asked %s for %s", r.URL.Path, body)
		}
		rw.WriteHeader(status)
		io.WriteString(rw, answer)
	}))
	defer service.Close()
	read := ownAgentsRead{serverOf: map[string]string{"crew:guest.test": service.URL, w.op.teamID: ""}, founded: func(string) bool { return false }, here: "did:aw:here"}
	out := machineEndOutput{ID: computerID, Agents: []endedAgent{{TeamID: "crew:guest.test", Name: "known", CertificateID: "c1", Status: "left"}}, elsewhere: map[membershipKey]bool{{"crew:guest.test", "c8"}: true, {"crew:other.test", "c7"}: true}}

	if err := out.askServices(ctx, person, read); err != nil {
		t.Fatal(err)
	}
	if got := statuses(out.Agents); got != "known=left,kept back=not_removed" || out.Agents[1].service != service.URL {
		t.Fatalf("the agents: %+v", out.Agents)
	}
	if len(out.arriving) != 1 || out.arriving[0].Name != "coming" || !strings.Contains(out.lines(), "coming was on its way into crew:guest.test") {
		t.Fatalf("on its way: %+v", out.arriving)
	}

	// An agent let in before the service recorded computers is only named; the
	// person has it taken out by its certificate.
	if got := statuses(out.Unknown); got != "older=not_removed,other old=not_removed" {
		t.Fatalf("of unknown computer: %s", got)
	}
	if want := "aweb machine remove " + computerID + " --also c6"; !strings.Contains(out.lines(), want) {
		t.Fatalf("no %q in:\n%s", want, out.lines())
	}
	// An agent that the person issued themselves and that has not joined yet is
	// ended by its own ID, which has its invitation taken back.
	if len(out.Direct) != 1 || out.Direct[0].ID != "did:aw:clerk" {
		t.Fatalf("invited: %+v", out.Direct)
	}
	if want := "  clerk, invited to crew:guest.test at 2026-12-27T09:00:00Z and not there yet\n    aweb machine remove did:aw:clerk\n"; !strings.Contains(out.lines(), want) {
		t.Fatalf("no %q in:\n%s", want, out.lines())
	}
	if missing := out.include([]string{"c6", "c8"}); !slices.Equal(missing, []string{"c8"}) {
		t.Fatalf("not found: %v", missing)
	}
	if err := out.askServices(ctx, person, read); err != nil || statuses(out.Unknown) != "other old=not_removed" || len(out.Direct) != 1 || len(out.Direct[0].Names) != 1 || statuses(out.Agents) != "known=left,kept back=not_removed,older=not_removed" {
		t.Fatalf("asked again: %+v, %+v, %v", out.Unknown, out.Agents, err)
	}

	// A hosted service without the route has open invitations all the same.
	hosted := ownAgentsRead{serverOf: map[string]string{"crew:acme.aweb.ai": service.URL}, founded: read.founded}
	settled := machineEndOutput{ID: computerID, elsewhere: map[membershipKey]bool{}}
	status, answer = http.StatusServiceUnavailable, `{"code":"evidence_unavailable"}`
	if err := settled.askServices(ctx, person, read); err != nil || !settled.unfinished() || !strings.Contains(settled.lines(), "evidence_unavailable") {
		t.Fatalf("a service that cannot answer: %+v, %v", settled, err)
	}
	// An aweb server that makes no invitations has no such route.
	status, answer = http.StatusNotFound, `{"detail":"Not Found"}`
	if err := settled.askServices(ctx, person, read); err != nil || settled.unfinished() {
		t.Fatalf("a server with no such route: %+v, %v", settled, err)
	}
	if err := settled.askServices(ctx, person, hosted); err != nil || !settled.unfinished() {
		t.Fatalf("a hosted service with no such route: %+v, %v", settled, err)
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
		_, err := executeMachineEnd(ctx, person, answering(true, &asked), id, nil, w.op.stack.TXTResolver())
		if err == nil || refusalCode(err) != "not_your_computer" || asked != "" {
			t.Fatalf("%s: %v (asked %q)", id, err, asked)
		}
	}
	if _, err := executeMachineEnd(ctx, person, answering(true, &asked), "no-such-computer", nil, w.op.stack.TXTResolver()); refusalCode(err) != "computer_not_found" {
		t.Fatalf("an unknown name: %v", err)
	}
}

// readFrom is what one server named.
func readFrom(agents ...awid.OwnAgent) (read ownAgentsRead) {
	for _, agent := range agents {
		read.agents = append(read.agents, ownAgent{OwnAgent: agent})
	}
	return read
}

// The person's keys sign a removal only on the word of the team's own server:
// another server that they use too could name any member of their team.
func TestAServerIsBelievedOnlyAboutItsOwnTeams(t *testing.T) {
	const own, other = "https://own.example", "https://other.example"
	serverOf := map[string]string{"crew:acme.com": own, "guests:other.com": other, "main:acme.com": ""}
	founded := func(domain string) bool { return domain == "acme.com" }
	victim := awid.OwnAgent{TeamID: "crew:acme.com", Alias: "victim", CertificateID: "c1"}
	read := ownAgentsRead{serverOf: serverOf, founded: founded}

	read.add(other, []awid.OwnAgent{
		victim,
		{TeamID: "main:acme.com", Alias: "of a team with no server"},
		{TeamID: "admin:acme.com", Alias: "of a team this computer does not know"},
		{TeamID: "guests:other.com", Alias: "mine"},
		{TeamID: "left:other.com", Alias: "of a team I left"},
	})
	var names []string
	for _, agent := range read.agents {
		names = append(names, agent.Alias+" at "+agent.service)
	}
	if got := strings.Join(names, ", "); got != "mine at "+other+", of a team I left at "+other {
		t.Fatalf("believed of the other server: %s", got)
	}
	if len(read.notRead) != 1 || read.notRead[0].TeamID != "admin:acme.com" {
		t.Fatalf("a team this computer does not know is not named: %+v", read.notRead)
	}

	read = ownAgentsRead{serverOf: serverOf, founded: founded}
	read.add(own, []awid.OwnAgent{victim})
	if len(read.agents) != 1 || read.agents[0].service != own {
		t.Fatalf("the team's own server is not believed: %+v", read)
	}
}

// Which ID an agent has, and where it ran, is the word of its team's server. It
// could name a computer that the person still has, to have them end it.
func TestAComputerIsNotTakenForAPermanentAgent(t *testing.T) {
	ran := func(alias, id string) awid.OwnAgent {
		return awid.OwnAgent{TeamID: "crew:acme.com", Alias: alias, DIDAW: id, RanOn: []string{"did:aw:lost"}}
	}
	read := readFrom(ran("librarian", "did:aw:permanent"), ran("this one", "did:aw:here"), ran("the desk", "did:aw:desk"),
		awid.OwnAgent{TeamID: "crew:acme.com", Alias: "builder", Computer: "did:aw:desk"})
	read.here = "did:aw:here"
	var on []string
	for _, agent := range read.agents {
		if read.on(agent, "did:aw:lost") {
			on = append(on, agent.Alias)
		}
	}
	if !slices.Equal(on, []string{"librarian"}) {
		t.Fatalf("offered for their end: %v", on)
	}

	// Nor is the lost computer itself, which would leave out what its answer
	// has to say of a computer.
	read.agents = append(read.agents, readFrom(
		awid.OwnAgent{TeamID: "crew:acme.com", Alias: "laptop", DIDAW: "did:aw:lost", RanOn: []string{"did:aw:x"}},
		awid.OwnAgent{TeamID: "crew:acme.com", Alias: "helper", Computer: "did:aw:lost"}).agents...)
	if read.permanent("did:aw:lost", nil) != nil || read.permanent("did:aw:permanent", nil) == nil {
		t.Fatal("a computer and an agent are taken for each other")
	}

	// An agent that no server has met has its address still, and no computer has
	// one.
	if agent := read.permanent("did:aw:clerk", []string{"acme.com/clerk"}); agent == nil || agent.named() != "clerk (acme.com/clerk, did:aw:clerk)" {
		t.Fatalf("an agent that has not joined yet: %+v", agent)
	}
	if read.permanent("did:aw:unmet", nil) != nil {
		t.Fatal("an ID with no address that nobody met is taken for an agent")
	}

	// Two teams' servers can name one certificate ID.
	twice := machineEndOutput{Unknown: []endedAgent{{TeamID: "crew:acme.com", CertificateID: "c1"}, {TeamID: "crew:other.com", CertificateID: "c1"}, {CertificateID: "c2"}}}
	if missing := twice.include([]string{"c1"}); len(missing) != 0 || len(twice.Agents) != 2 || len(twice.Unknown) != 1 {
		t.Fatalf("taken out by one certificate ID: %+v", twice)
	}

	// Once the ID is ended, an error does not say that it is not.
	if text := (machineEndOutput{Revoked: "now"}).unfinishedEnd(errors.New("stopped")).Error(); !strings.HasPrefix(text, "its ID is ended") {
		t.Fatalf("an ended ID: %s", text)
	}

	// One that is not known to be a computer is asked about by its ID, and by
	// the address that the registry gives it.
	agent := permanentAgent{ID: "did:aw:other", Name: "librarian", team: "crew:acme.com"}
	if text := agent.named(); text != "The agent called librarian in crew:acme.com (did:aw:other)" {
		t.Fatalf("no address was looked for: %s", text)
	}
	agent.looked = true
	for _, want := range []string{"called librarian in crew:acme.com, which has no address (did:aw:other)", "End did:aw:other for good?", "say no if you do not know this ID"} {
		if !strings.Contains(agent.question(), want) {
			t.Fatalf("no %q in %s", want, agent.question())
		}
	}
	agent.Addresses = []string{"acme.com/clerk"}
	for _, want := range []string{"called librarian in crew:acme.com, whose address is acme.com/clerk (did:aw:other)", "End acme.com/clerk for good?"} {
		if !strings.Contains(agent.question(), want) {
			t.Fatalf("no %q in %s", want, agent.question())
		}
	}
}

func TestAComputerIsFoundByItsNameOnlyWhenOneHasIt(t *testing.T) {
	read := readFrom([]awid.OwnAgent{
		{TeamID: "crew:acme.com", Computer: "did:aw:one", Hostname: "Laptop", LastSeen: "2026-12-20T10:00:00Z"},
		{TeamID: "main:acme.com", Computer: "did:aw:one", Hostname: "laptop", LastSeen: "2026-12-21T10:00:00Z"},
		{TeamID: "crew:acme.com", Computer: "did:aw:two", Hostname: "desk"},
		{TeamID: "crew:acme.com", Computer: "did:aw:three", Hostname: "desk"},
		{TeamID: "crew:acme.com", Hostname: "shown-nothing"},
		{TeamID: "crew:acme.com", DIDAW: "did:aw:permanent", RanOn: []string{"did:aw:one"}, Hostname: "laptop"},
		{TeamID: "crew:acme.com", DIDAW: "did:aw:four", Hostname: "alone"},
	}...)
	if id, err := computerNamed("alone", read); err != nil || id != "did:aw:four" {
		t.Fatalf("a computer that started no agent: %q, %v", id, err)
	}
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

	// Two permanent agents of the founder's ran there: each has its own ID,
	// directly under them.
	permanent := func(name string) (id, certificate string) {
		t.Helper()
		home, id := selectedPersonsMachine(t, ctx, resolver, w.pin, founder.ID, founder.Domain)
		added, err := addTeamMember(ctx, teamAddMemberRequest{Team: "crew", Namespace: w.domain, DID: didKeyOfHome(t, home), DIDAW: id, Name: name, Global: true}, resolver, founderTeamController(w.home, resolver))
		if err != nil {
			t.Fatalf("admit %s: %v", name, err)
		}
		if _, err := executeTeamFetchCert(ctx, home, w.domain, "crew", added.CertificateID, false, resolver); err != nil {
			t.Fatalf("install %s's certificate: %v", name, err)
		}
		if _, err := executeWorkspaceConnect(ctx, home, base, crew, resolver); err != nil {
			t.Fatalf("connect %s: %v", name, err)
		}
		if name == "librarian" {
			controller, err := orgcreate.LoadProtectedKey(filepath.Join(w.home, "controller.key"))
			if err != nil {
				t.Fatal(err)
			}
			registry, err := registrysel.Client(resolver, w.pin)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := registry.RegisterAddressAt(ctx, w.pin, w.domain, name, id, didKeyOfHome(t, home), controller); err != nil {
				t.Fatalf("register %s's address: %v", name, err)
			}
		}
		own, _, err := signedTeamClient(ctx, home, crew, nil)
		if err != nil {
			t.Fatal(err)
		}
		session := newKey(t)
		grant, err := own.MintIdentityGrant(ctx, &aweb.IdentityGrantMintRequest{GrantDIDKey: didOf(session), Scopes: []string{"mail.read"}, TTLSeconds: 600})
		if err != nil {
			t.Fatalf("a run of %s: %v", name, err)
		}
		run, err := awid.NewWithGrant(base, session, grant.GrantID)
		if err != nil {
			t.Fatal(err)
		}
		if err := run.Put(ctx, runMachinePath, map[string]string{"machine": computerID}, nil); err != nil {
			t.Fatalf("%s's run names its computer: %v", name, err)
		}
		return id, added.CertificateID
	}
	librarian, librarianIn := permanent("librarian")
	clerk, clerkIn := permanent("clerk")
	// One that only a later look finds was never asked about.
	unasked := machineEndOutput{ID: computerID, elsewhere: map[membershipKey]bool{}}
	if err := unasked.lookAgain(ctx, noKeychain(t, founder.ID, founder.Domain, &bytes.Buffer{}), resolver); err != nil || len(unasked.Permanent) != 2 || !strings.Contains(unasked.Permanent[0].Reason, "found only after your answer") {
		t.Fatalf("found late: %+v, %v", unasked, err)
	}

	// One more comes in while the question waits for its answer.
	late := person.seatUnderMachine(t, ctx, computer, computerID)
	lateCertificate := ""
	var questions []string
	answers := func(question string) (bool, error) {
		questions = append(questions, question)
		if len(questions) == 1 {
			lateCertificate = admitted(late, "crew", "late")
		}
		return !strings.Contains(question, "End "+clerk+" for good?"), nil
	}
	out, err := executeMachineEnd(ctx, noKeychain(t, founder.ID, founder.Domain, &bytes.Buffer{}), answers, computerID, nil, resolver)
	if err != nil || out.Revoked == "" || !out.FounderKeys {
		t.Fatalf("end the computer: %+v, %v", out, err)
	}
	got := strings.Split(statuses(out.Agents), ",")
	slices.Sort(got)
	if want := []string{"builder=revoked", "clerk=revoked", "helper=revoked", "late=revoked", "librarian=revoked"}; !slices.Equal(got, want) {
		t.Fatalf("its agents: %v", got)
	}
	// Each permanent agent has a question of its own; a yes ends its ID.
	if len(questions) != 3 || len(out.Permanent) != 2 {
		t.Fatalf("asked %q; permanent agents %+v", questions, out.Permanent)
	}
	for _, agent := range out.Permanent {
		if ended := agent.Revoked != ""; ended != (agent.ID == librarian) || agent.Reason != "" || agent.ID != librarian && agent.ID != clerk {
			t.Fatalf("a permanent agent: %+v", agent)
		}
	}
	// main has no server here, so nobody can say who is in it: it is named.
	if len(out.NotRead) != 1 || out.NotRead[0].TeamID != awid.BuildTeamID(w.domain, "main") {
		t.Fatalf("the teams not read: %+v", out.NotRead)
	}
	registry, err := registrysel.Client(resolver, w.pin)
	if err != nil {
		t.Fatal(err)
	}
	for certificate, want := range map[string]string{librarianIn: "revoked", clerkIn: "revoked", inAdmin: "revoked", inCrew: "revoked", lateCertificate: "revoked", silent: "active"} {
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
	for _, want := range []string{"librarian (" + w.domain + "/librarian, " + librarian + ") is ended for good", "called clerk in " + crew + ", which has no address (" + clerk + "), is NOT ended", "aweb machine remove " + clerk, "--team-id " + admin, "--team-id " + crew, "may be missing", "your organization's keys"} {
		if !strings.Contains(text, want) {
			t.Fatalf("the answer does not say %q:\n%s", want, text)
		}
	}

	// A second run still says the address of an agent that is ended.
	second, err := executeMachineEnd(ctx, noKeychain(t, founder.ID, founder.Domain, &bytes.Buffer{}), func(string) (bool, error) { return true, nil }, librarian, nil, resolver)
	if err != nil || second.Revoked == "" || !strings.HasPrefix(second.lines(), w.domain+"/librarian is ended for good.") {
		t.Fatalf("the ended librarian: %+v, %v", second, err)
	}

	// The command that the answer gives for clerk asks about an agent.
	asked := ""
	ended, err := executeMachineEnd(ctx, noKeychain(t, founder.ID, founder.Domain, &bytes.Buffer{}), answering(true, &asked), clerk, nil, resolver)
	if err != nil || ended.Revoked == "" || !strings.Contains(asked, "End "+clerk+" for good?") || strings.Contains(asked, "computer can be added again") || !strings.HasPrefix(ended.lines(), clerk+" is ended for good.") {
		t.Fatalf("end the clerk: %q, %+v, %v", asked, ended, err)
	}

	// --also takes out no member that is not known to be the founder's own,
	// though their team key is here and could.
	again, err := executeMachineEnd(ctx, noKeychain(t, founder.ID, founder.Domain, &bytes.Buffer{}), func(string) (bool, error) { return true, nil }, computerID, []string{silent}, resolver)
	if err != nil || !slices.Equal(again.NotFound, []string{silent}) || again.Status != removalPartial {
		t.Fatalf("a member nobody showed to be theirs: %+v, %v", again, err)
	}
	if status, err := registry.GetTeamCertificateStatus(ctx, w.pin, w.domain, "crew", silent); err != nil || status.Status != "active" {
		t.Fatalf("it was taken out: %+v, %v", status, err)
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
	permanent := permanentAgent{ID: "did:aw:one", Name: evil, Reason: evil}
	out.Permanent = []permanentAgent{permanent}
	_, ambiguous := computerNamed("desk", readFrom([]awid.OwnAgent{
		{TeamID: evil, Computer: "did:aw:one", Hostname: "desk"}, {TeamID: "crew:acme.com", Computer: "did:aw:two", Hostname: "desk"},
	}...))
	for what, text := range map[string]string{"question": out.question(), "answer": out.lines(), "names": ambiguous.Error(), "permanent agent": permanent.question() + "did:aw:one"} {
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
