package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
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
		args := []string{"id", "namespace", "set-delivery-origin", "--domain", domain, "--origin", origin, "--json"}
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
