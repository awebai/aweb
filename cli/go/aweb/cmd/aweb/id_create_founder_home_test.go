package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

func TestAddressedAgentThroughExistingFounding(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	for _, marker := range agentRuntimeMarkers {
		t.Setenv(marker, "")
	}
	asked := registryRequests{receipts: filepath.Join(canonicalDir(t), "founder-registry-requests.jsonl")}
	world := newFoundedWorld(t, ctx, "AW_COMMAND_HTTP_RECEIPTS="+asked.receipts)
	service, resolver := world.stack.ServerURL, world.stack.TXTResolver()
	registry := awid.NewAWIDRegistryClient(world.stack.RegistryHTTPClient(t), resolver)
	if err := registry.TrustRegistryOrigin(world.pin); err != nil {
		t.Fatal(err)
	}
	team := awid.BuildTeamID(world.domain, "admin")
	if err := serveTeam(ctx, team, service, true, resolver, founderTeamAuthority(world.home, resolver)); err != nil {
		t.Fatal(err)
	}
	destination := freshHome(t)
	client, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(domain string, extra ...string) awebRun {
		t.Helper()
		args := []string{"--identity-home", destination.Root, "id", "create", "--name", "keeper", "--domain", domain, "--json"}
		return runAweb(t, ctx, client, canonicalDir(t), service, []string{clientZoneEnv + "=" + world.stack.zoneAddress()}, append(args, extra...)...)
	}
	for _, attempt := range []struct {
		domain, diagnostic string
		args               []string
	}{
		{world.domain, "holds no controller", nil},
		{world.person.Domain, "founder_setup_conflict", []string{"--founder-home", world.home}},
		{world.domain, "without --controller-home or --registry", []string{"--founder-home", world.home, "--controller-home", world.home}},
	} {
		refused := run(attempt.domain, attempt.args...)
		if refused.exit == 0 || !strings.Contains(string(refused.stdout)+string(refused.stderr), attempt.diagnostic) {
			t.Fatalf("unexpected addressed create result %d\nstdout: %s\nstderr: %s", refused.exit, refused.stdout, refused.stderr)
		}
		requireNoFile(t, destination.Root)
	}
	t.Run("recognised agent runtime cannot use the founder controller", func(t *testing.T) {
		t.Setenv("OATS_INSTANCE_HOME", canonicalDir(t))
		refused := run(world.domain, "--founder-home", world.home)
		if refused.exit == 0 || !strings.Contains(string(refused.stdout)+string(refused.stderr), "agent runtime cannot act") {
			t.Fatalf("agent runtime addressed create: %d %s %s", refused.exit, refused.stdout, refused.stderr)
		}
		requireNoFile(t, destination.Root)
	})
	_, _, err = registry.GetNamespaceAddressAt(ctx, world.pin, world.domain, "keeper")
	if status, ok := awid.HTTPStatusCode(err); !ok || status != http.StatusNotFound {
		t.Fatalf("a refused founder selector had an unknown or accepted address effect: %v", err)
	}
	before := homeFiles(t, world.home)
	personKey := filepath.Join(world.home, "founder.key")
	if err := os.Chmod(personKey, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(personKey, 0o600) })
	stop := errors.New("interrupt after the exact founder address claim")
	afterIDCreateClaim = func() error { return stop }
	t.Cleanup(func() { afterIDCreateClaim = nil })
	request := idCreateRequest{Name: "keeper", Domain: world.domain, FounderHome: world.home, Resolver: resolver}
	if _, err := executeIDCreate(ctx, destination, request); !errors.Is(err, stop) || !strings.Contains(err.Error(), "--founder-home") {
		t.Fatalf("interrupted addressed create did not keep the explicit founder selection: %v", err)
	}
	afterIDCreateClaim = nil
	claimed, _, err := registry.GetNamespaceAddressAt(ctx, world.pin, world.domain, "keeper")
	if err != nil {
		t.Fatal(err)
	}
	recovered := run(world.domain, "--founder-home", world.home)
	if recovered.exit != 0 {
		t.Fatalf("founder recovery exit %d\nstdout: %s\nstderr: %s", recovered.exit, recovered.stdout, recovered.stderr)
	}
	var created idCreateOutput
	if err := json.Unmarshal(recovered.stdout, &created); err != nil {
		t.Fatal(err)
	}
	if created.DIDAW != claimed.DIDAW || created.DIDKey != claimed.CurrentDIDKey || created.Address != world.domain+"/keeper" ||
		created.RegistryURL != world.pin {
		t.Fatalf("recovery %+v did not settle the current exact claim %+v", created, claimed)
	}
	if err := os.Chmod(personKey, 0o600); err != nil {
		t.Fatal(err)
	}
	wantUnchanged(t, world.home, before)
	requireNoFile(t, filepath.Join(destination.Root, "controllers"))

	// The team has a mounted service while the namespace route is still empty.
	// The explicit operator command below changes only the inherited default.
	if claimed.Delivery != nil && claimed.Delivery.Origin != "" {
		t.Fatalf("agent creation unexpectedly changed namespace delivery: %+v", claimed.Delivery)
	}
	setOrigin := func(domain, origin string, authority ...string) awebRun {
		t.Helper()
		args := []string{"org", "set-delivery-origin", "--domain", domain, "--origin", origin, "--json"}
		return runAweb(t, ctx, client, canonicalDir(t), service, []string{clientZoneEnv + "=" + world.stack.zoneAddress()}, append(args, authority...)...)
	}
	founder := []string{"--founder-home", world.home}
	deliveryOrigin := strings.TrimSuffix(service, "/api")
	count := len(asked.since(t, 0))
	for _, attempt := range []struct {
		domain, origin, diagnostic string
		authority                  []string
	}{
		{world.domain, deliveryOrigin, "requires an explicit", nil},
		{world.domain, deliveryOrigin, "requires exactly one explicit", append([]string{"--identity-home", destination.Root}, founder...)},
		{world.person.Domain, deliveryOrigin, "founder_setup_conflict", founder},
		{world.domain, service, "origin only", founder},
	} {
		refused := setOrigin(attempt.domain, attempt.origin, attempt.authority...)
		if refused.exit == 0 || !strings.Contains(string(refused.stdout)+string(refused.stderr), attempt.diagnostic) {
			t.Fatalf("delivery refusal exit %d\nstdout: %s\nstderr: %s", refused.exit, refused.stdout, refused.stderr)
		}
	}
	const update = "PATCH /v1/namespaces/{}"
	if slices.Contains(asked.since(t, count), update) {
		t.Fatal("a refused selector sent a namespace update")
	}
	const alternate = "https://other.example"
	if result := setOrigin(world.domain, alternate, founder...); result.exit != 0 || !strings.Contains(string(result.stdout), `"status":"updated"`) {
		t.Fatalf("explicit alternate delivery origin: %d %s %s", result.exit, result.stdout, result.stderr)
	}
	spare := runAweb(t, ctx, client, canonicalDir(t), service, []string{clientZoneEnv + "=" + world.stack.zoneAddress()},
		"--identity-home", freshHome(t).Root, "id", "create", "--domain", world.domain, "--name", "spare", "--founder-home", world.home, "--json")
	if spare.exit != 0 {
		t.Fatalf("create with another existing origin: %d %s %s", spare.exit, spare.stdout, spare.stderr)
	}
	_, origin := routeAt(t, ctx, resolver, world.pin, world.domain)
	if origin != alternate {
		t.Fatalf("agent create changed the pre-existing delivery origin to %q", origin)
	}
	count = len(asked.since(t, 0))
	if result := setOrigin(world.domain, deliveryOrigin, founder...); result.exit != 0 || !strings.Contains(string(result.stdout), `"status":"updated"`) {
		t.Fatalf("explicit delivery origin update: %d %s %s", result.exit, result.stdout, result.stderr)
	}
	if !slices.Contains(asked.since(t, count), update) {
		t.Fatal("the explicit origin update produced no registry write receipt")
	}
	count = len(asked.since(t, 0))
	if result := setOrigin(world.domain, deliveryOrigin, founder...); result.exit != 0 || !strings.Contains(string(result.stdout), `"status":"unchanged"`) {
		t.Fatalf("repeat delivery origin: %d %s %s", result.exit, result.stdout, result.stderr)
	}
	if slices.Contains(asked.since(t, count), update) {
		t.Fatal("the unchanged origin sent a registry write")
	}
	person := world.person.personAtTerminal(true, nil)
	invite, err := executeIDChildInvite(ctx, person, idChildInviteRequest{
		Kind: "agent", Recipient: "keeper", SubjectID: created.DIDAW, Expires: time.Hour, Resolver: resolver,
	})
	if err != nil {
		t.Fatal(err)
	}
	agent := resolvedHome(t, destination.Root)
	exchange, payload, err := executeIDParentRequest(agent, idParentRequestInput{
		InvitationID: invite.InvitationID, Parent: world.person.Person.StableID, Domain: world.person.Domain,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeIDChildReceive(ctx, person, payload, resolver); err != nil {
		t.Fatal(err)
	}
	response, err := executeIDChildApprove(ctx, person, exchange.RequestID, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeIDParentImport(ctx, agent, response, idParentImportInput{Domain: world.person.Domain, Resolver: resolver}); err != nil {
		t.Fatal(err)
	}
	member, err := addTeamMember(ctx, teamAddMemberRequest{Team: "admin", Namespace: world.domain, Member: created.Address},
		resolver, founderTeamController(world.home, resolver))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeTeamFetchCert(ctx, agent, world.domain, "admin", member.CertificateID, false, resolver); err != nil {
		t.Fatal(err)
	}
	if _, err := executeWorkspaceConnect(ctx, agent, service, team, resolver); err != nil {
		t.Fatal(err)
	}
	privateDir := filepath.Join(canonicalDir(t), "handoff")
	if err := os.Mkdir(privateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(privateDir, "agent.json")
	handoff := runAweb(t, ctx, client, canonicalDir(t), service, []string{clientZoneEnv + "=" + world.stack.zoneAddress()},
		"--identity-home", agent.Root, "id", "team", "fetch-cert", "--namespace", world.domain, "--team", "admin",
		"--cert-id", member.CertificateID, "--subject-id", created.DIDAW, "--export", path, "--json")
	if handoff.exit != 0 {
		t.Fatalf("subject handoff exit %d\nstdout: %s\nstderr: %s", handoff.exit, handoff.stdout, handoff.stderr)
	}
	raw := mustRead(t, path)
	evidence, err := parseMembershipHandback(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.CheckAgentMembershipHandback(ctx, evidence, awid.ExpectedAgentMembership{
		RegistryURL: world.pin, TeamID: team, CertificateID: member.CertificateID, AgentDIDAW: created.DIDAW, AgentDIDKey: created.DIDKey,
	}); err != nil {
		t.Fatal(err)
	}
	_, origin = routeAt(t, ctx, resolver, world.pin, world.domain)
	if origin != deliveryOrigin || slices.Contains(asked.since(t, count), update) {
		t.Fatal("admission, connect or export changed the namespace delivery origin")
	}
	digest := sha256.Sum256(raw)
	t.Logf("founded organization %s, distinct owner issuer %s, exact agent %s and team %s, signed handback sha256 %s",
		world.domain, world.person.Domain, created.DIDAW, team, hex.EncodeToString(digest[:]))
}

// Whoever creates an agent signs for it (product spec v1 section 13;
// aweb-aegi.13): a person who creates an addressed agent with the founding's
// home is asked once, naming the agent and themselves, and the agent then
// answers to them, so the organisation's plan accepts it and its team admits
// it. With nobody at a terminal, or a no, the agent is created unsigned and
// the answer gives the owner's command; the same command run again goes on.
func TestIDCreateWithTheFoundingsHomeSignsForTheAgent(t *testing.T) {
	for _, marker := range agentRuntimeMarkers {
		t.Setenv(marker, "")
	}
	org := foundOrg(t)
	ctx, resolver := t.Context(), org.stack.TXTResolver()
	selection, _ := selectedFounder(t, org.foundedWorld)
	var questions []string
	answer := func(yes bool, err error) *personSelection {
		person := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
		person.Terminal = func() error { return nil }
		person.Confirm = func(question string) (bool, error) {
			questions = append(questions, question)
			return yes, err
		}
		return person
	}
	create := func(home standinghome.Home, name string, person *personSelection) (idCreateOutput, error) {
		t.Helper()
		return createAndSign(ctx, home, name, org.domain, func(ctx context.Context) (idCreateOutput, error) {
			return executeIDCreate(ctx, home, idCreateRequest{Name: name, Domain: org.domain, FounderHome: org.home, Resolver: resolver})
		}, person, resolver)
	}
	command := "aweb id child invite --human " + selection.ID + " --human-domain " + selection.Domain + " --kind agent --subject-id "

	// Nobody at a terminal: created as before, and the answer says how its
	// owner signs for it.
	alone := freshHome(t)
	out, err := create(alone, "scribe", nil)
	if err != nil || out.HumanID != "" || !strings.Contains(out.Unsigned, command+out.DIDAW) || len(questions) != 0 {
		t.Fatalf("create with nobody at a terminal: %+v, %v, asked %q", out, err, questions)
	}
	if who, err := executeWho(ctx, resolvedHome(t, alone.Root), "", resolver); err != nil || who.HumanID != nil {
		t.Fatalf("an agent nobody signed for answers to %+v, %v", who, err)
	}

	// A no: created, unsigned, said so, asked once by name.
	home := freshHome(t)
	out, err = create(home, "librarian", answer(false, nil))
	if err != nil || out.HumanID != "" || !strings.Contains(out.Unsigned, "you did not take responsibility for it") || !strings.Contains(out.Unsigned, command+out.DIDAW) {
		t.Fatalf("create with a no: %+v, %v", out, err)
	}
	if len(questions) != 1 || !strings.Contains(questions[0], org.domain+"/librarian") || !strings.Contains(questions[0], "Will you take responsibility for it?") {
		t.Fatalf("the question should name the agent and what a yes means, once: %q", questions)
	}
	created := out

	// A signing that stops is said so, and the same command goes on with
	// the agent it created: nothing is created twice.
	standing := resolvedHome(t, home.Root)
	if _, err := create(standing, "librarian", answer(false, errors.New("the terminal went away"))); err == nil || !strings.Contains(err.Error(), "Run the same command again") {
		t.Fatalf("a stopped signing: %v", err)
	}
	questions = nil
	out, err = create(standing, "librarian", answer(true, nil))
	if err != nil || out.HumanID != selection.ID || out.Unsigned != "" || out.DIDAW != created.DIDAW || out.DIDKey != created.DIDKey || len(questions) != 1 {
		t.Fatalf("create again with a yes: %+v, %v, asked %q", out, err, questions)
	}
	who, err := executeWho(ctx, standing, "", resolver)
	if err != nil || who.IdentityValid == nil || !*who.IdentityValid || who.HumanID == nil || *who.HumanID != selection.ID {
		t.Fatalf("the created agent's owner: %+v, %v", who, err)
	}
	// A signed agent is complete: the same command is refused as before.
	if _, err := create(standing, "librarian", answer(true, nil)); err == nil || len(questions) != 1 {
		t.Fatalf("create over a signed agent: %v, asked %q", err, questions)
	}

	// A directory whose identity is not the one registered at the address
	// it claims is refused before anyone is asked: the question names D/N.
	other, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(alone.Root, "identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	other.Address = org.domain + "/librarian"
	writeIdentity(t, alone.Root, *other)
	if _, err := create(resolvedHome(t, alone.Root), "librarian", answer(true, nil)); refusalCode(err) != "created_identity_conflict" || len(questions) != 1 {
		t.Fatalf("an identity that is not the address's: %v, asked %q", err, questions)
	}

	// What the person does next works with no further signing: the plan
	// accepts the declaration and the team admits the agent.
	org.define(t, fmt.Sprintf("  admin: {}\n  main: {souls: [s], permanent-agents: {librarian: {soul: s, owner: %s}}}\n", selection.ID))
	if plan, err := org.plan(t); err != nil || !strings.Contains(plan, "add permanent agent "+created.DIDAW+" to team main") {
		t.Fatalf("plan of the agent its creator signed for: %q, %v", plan, err)
	}
	if _, err := addTeamMember(ctx, teamAddMemberRequest{Team: "main", Namespace: org.domain, Member: org.domain + "/librarian"},
		resolver, founderTeamController(org.home, resolver)); err != nil {
		t.Fatalf("admit the agent its creator signed for: %v", err)
	}
	if _, err := addTeamMember(ctx, teamAddMemberRequest{Team: "main", Namespace: org.domain, Member: org.domain + "/scribe"},
		resolver, founderTeamController(org.home, resolver)); refusalCode(err) != "agent_owner_missing" {
		t.Fatalf("admit the agent nobody signed for: %v", err)
	}
}

// The person's own ID may be of another domain than the agent's: the agent's
// chain is then of the domain that issued the person, and its address of the
// organisation's.
func TestAPersonOfAnotherDomainSignsForTheAgentTheyCreate(t *testing.T) {
	for _, marker := range agentRuntimeMarkers {
		t.Setenv(marker, "")
	}
	org := foundOrg(t)
	ctx, resolver := t.Context(), org.stack.TXTResolver()
	person := personTerminal(org.person)
	person.Confirm = func(string) (bool, error) { return true, nil }
	if person.Domain == org.domain {
		t.Fatalf("the person's ID is of the agent's own domain, %s", org.domain)
	}
	home := freshHome(t)
	out, err := createAndSign(ctx, home, "librarian", org.domain, func(ctx context.Context) (idCreateOutput, error) {
		return executeIDCreate(ctx, home, idCreateRequest{Name: "librarian", Domain: org.domain, FounderHome: org.home, Resolver: resolver})
	}, person, resolver)
	if err != nil || out.HumanID != person.ID || out.Unsigned != "" {
		t.Fatalf("create and sign: %+v, %v", out, err)
	}
	who, err := executeWho(ctx, resolvedHome(t, home.Root), "", resolver)
	if err != nil || who.IdentityValid == nil || !*who.IdentityValid || who.HumanID == nil || *who.HumanID != person.ID {
		t.Fatalf("the agent's owner: %+v, %v", who, err)
	}
	if _, err := addTeamMember(ctx, teamAddMemberRequest{Team: "main", Namespace: org.domain, Member: org.domain + "/librarian"},
		resolver, founderTeamController(org.home, resolver)); err != nil {
		t.Fatalf("the team admits it: %v", err)
	}
}
