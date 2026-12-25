package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"fmt"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/idexchange"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// controllerHome is a standing home that is no member of world's team but
// holds its team key, in aw's format at team-keys/<domain>/<team>.key.
func (w *teamWorld) controllerHome(t *testing.T) string {
	t.Helper()
	home := memberHome(t, w.stack.RegistryURL, w.teamID, "", newKey(t), nil)
	keyPath := filepath.Join(home, "team-keys", w.domain, w.team+".key")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveSigningKey(keyPath, w.teamKey); err != nil {
		t.Fatal(err)
	}
	return home
}

// addressed registers key's stable identity and the address name in world's
// namespace, returning the address and the did:aw.
func (w *teamWorld) addressed(t *testing.T, ctx context.Context, name string, key ed25519.PrivateKey) (string, string) {
	t.Helper()
	didAW := awid.ComputeStableID(key.Public().(ed25519.PublicKey))
	if _, err := w.registry.RegisterIdentity(ctx, w.stack.RegistryURL, didOf(key), didAW, key); err != nil {
		t.Fatalf("register %s's identity: %v", name, err)
	}
	if _, err := w.registry.RegisterAddressAt(ctx, w.stack.RegistryURL, w.domain, name, didAW, didOf(key), w.namespaceKey); err != nil {
		t.Fatalf("register %s's address: %v", name, err)
	}
	return w.domain + "/" + name, didAW
}

// members reads world's roster as its controller.
func (w *teamWorld) members(t *testing.T, ctx context.Context, controller string) teamMembersOutput {
	t.Helper()
	out, err := executeTeamMembers(ctx, resolvedHome(t, controller), w.teamID, w.stack.RegistryURL, false, w.stack.TXTResolver())
	if err != nil {
		t.Fatalf("members: %v", err)
	}
	return out
}

// The home holding the team key signs a local seat's certificate for its
// did:key and registers it: the registry then lists the seat, and the answer
// says how the seat fetches it.
func TestIDTeamAddMemberAdmitsASeatByItsKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	controller := world.controllerHome(t)
	seat := newKey(t)

	out, err := executeTeamAddMember(ctx, resolvedHome(t, controller), teamAddMemberRequest{
		Team: world.team, Namespace: world.domain, DID: didOf(seat), Name: "seat", Registry: world.stack.RegistryURL,
	}, world.stack.TXTResolver())
	if err != nil {
		t.Fatalf("add-member: %v", err)
	}
	if out.Status != "added" || out.TeamID != world.teamID || out.Member != didOf(seat) || out.CertificateID == "" {
		t.Fatalf("add-member %+v", out)
	}
	if want := "aweb id team fetch-cert --namespace " + world.domain + " --team crew --cert-id " + out.CertificateID; out.FetchCommand != want {
		t.Fatalf("fetch command %q, want %q", out.FetchCommand, want)
	}
	roster := world.members(t, ctx, controller)
	if len(roster.Members) != 1 || roster.Members[0].Alias != "seat" || roster.Members[0].MemberDIDKey != didOf(seat) ||
		roster.Members[0].IdentityScope != awid.IdentityModeLocal || roster.Members[0].CertificateID != out.CertificateID {
		t.Fatalf("roster %+v, want the local seat", roster.Members)
	}
}

// --member takes the member's key and stable identity from its registered
// address, and the certificate is global.
func TestIDTeamAddMemberAdmitsAnAddressedMember(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	world := newTeamWorld(t, ctx)
	controller := world.controllerHome(t)
	// The team asks who signed for an agent, so alice answers to a person.
	people := seatBindingMembershipWorld{
		person:  registeredPerson(t, ctx, world.stack, world.stack.RegistryURL, world.domain, world.namespaceKey),
		binding: seatBinding{Issuer: seatBindingIssuer{RegistryURL: world.stack.RegistryURL, Domain: world.domain}},
	}
	alice := people.registeredUnder(t, ctx, people.personHolder(t))
	key, didAW, address := alice.key, alice.id, world.domain+"/alice"
	if _, err := world.registry.RegisterAddressAt(ctx, world.stack.RegistryURL, world.domain, "alice", didAW, alice.didKey, world.namespaceKey); err != nil {
		t.Fatalf("register alice's address: %v", err)
	}

	out, err := executeTeamAddMember(ctx, resolvedHome(t, controller), teamAddMemberRequest{
		Team: world.team, Namespace: world.domain, Member: address, Registry: world.stack.RegistryURL,
	}, world.stack.TXTResolver())
	if err != nil {
		t.Fatalf("add-member --member: %v", err)
	}
	if out.MemberAddress != address || out.Member != address {
		t.Fatalf("add-member %+v", out)
	}
	roster := world.members(t, ctx, controller)
	if len(roster.Members) != 1 || roster.Members[0].MemberAddress != address || roster.Members[0].MemberDIDAW != didAW ||
		roster.Members[0].MemberDIDKey != didOf(key) || roster.Members[0].IdentityScope != awid.IdentityModeGlobal || roster.Members[0].Alias != "alice" {
		t.Fatalf("roster %+v, want alice, global", roster.Members)
	}
}

// An address given with --did must be that member's: one registered to
// another identity is refused, and nothing is registered.
func TestIDTeamAddMemberRefusesAnotherMembersAddress(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	controller := world.controllerHome(t)
	address, _ := world.addressed(t, ctx, "alice", newKey(t))
	other := newKey(t)

	_, err := executeTeamAddMember(ctx, resolvedHome(t, controller), teamAddMemberRequest{
		Team: world.team, Namespace: world.domain, DID: didOf(other), Name: "alice", Global: true,
		DIDAW: awid.ComputeStableID(other.Public().(ed25519.PublicKey)), Address: address, Registry: world.stack.RegistryURL,
	}, world.stack.TXTResolver())
	if err == nil || !strings.Contains(err.Error(), "belongs to") {
		t.Fatalf("add-member with another's address: %v, want it refused", err)
	}
	if roster := world.members(t, ctx, controller); len(roster.Members) != 0 {
		t.Fatalf("a refused add-member registered %+v", roster.Members)
	}
}

// Only the holder of the team key adds members: a home without it is refused
// before anything is signed.
func TestIDTeamAddMemberNeedsTheTeamKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	controller := world.controllerHome(t)
	stranger := memberHome(t, world.stack.RegistryURL, world.teamID, "", newKey(t), nil)

	_, err := executeTeamAddMember(ctx, resolvedHome(t, stranger), teamAddMemberRequest{
		Team: world.team, Namespace: world.domain, DID: didOf(newKey(t)), Name: "seat", Registry: world.stack.RegistryURL,
	}, world.stack.TXTResolver())
	if err == nil || !strings.Contains(err.Error(), "team controller key") {
		t.Fatalf("add-member without the team key: %v, want it refused", err)
	}
	if roster := world.members(t, ctx, controller); len(roster.Members) != 0 {
		t.Fatalf("a refused add-member registered %+v", roster.Members)
	}
}

// aw's usage rules, checked before any read: one of --member and --did, and
// --did names the member.
func TestIDTeamAddMemberChecksItsUsage(t *testing.T) {
	home := memberHome(t, "https://registry.example", "crew:example.com", "", newKey(t), nil)
	for _, c := range []struct {
		request teamAddMemberRequest
		want    string
	}{
		{teamAddMemberRequest{Namespace: "example.com", DID: "did:key:z", Name: "a"}, "--team is required"},
		{teamAddMemberRequest{Team: "crew", DID: "did:key:z", Name: "a"}, "--namespace is required"},
		{teamAddMemberRequest{Team: "crew", Namespace: "example.com"}, "one of --member or --did"},
		{teamAddMemberRequest{Team: "crew", Namespace: "example.com", Member: "example.com/a", DID: "did:key:z"}, "mutually exclusive"},
		{teamAddMemberRequest{Team: "crew", Namespace: "example.com", DID: "did:key:z"}, "--name is required"},
		{teamAddMemberRequest{Team: "crew", Namespace: "example.com", DID: "did:key:z", Name: "a", Address: "example.com/a", DIDAW: "did:aw:z"}, "--address requires --global"},
		{teamAddMemberRequest{Team: "crew", Namespace: "example.com", DID: "did:key:z", Name: "a", Address: "example.com/a", Global: true}, "--did-aw is required"},
	} {
		_, err := executeTeamAddMember(context.Background(), resolvedHome(t, home), c.request, nil)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v, want %q", c.request, err, c.want)
		}
	}
}

func TestIDTeamAddMemberFromFounderHome(t *testing.T) {
	for _, marker := range agentRuntimeMarkers {
		t.Setenv(marker, "")
	}
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	receipts := registryRequests{receipts: filepath.Join(canonicalDir(t), "requests.jsonl")}
	t.Setenv("AW_COMMAND_HTTP_RECEIPTS", receipts.receipts)
	world := foundedOrg{newFoundedWorld(t, t.Context())}
	world.createTeam(t, "crew")
	resolver := world.stack.TXTResolver()
	oldServiceResolver, oldResolver := teamServiceResolver, net.DefaultResolver
	teamServiceResolver, net.DefaultResolver = resolver, zoneResolver(world.stack.zoneAddress())
	t.Cleanup(func() { teamServiceResolver, net.DefaultResolver = oldServiceResolver, oldResolver })
	teamID := awid.BuildTeamID(world.domain, "crew")
	registry := world.client(t)

	// The fixture registers the subject and assigns its address separately.
	// The admission command must only open the original team key.
	resident := freshHome(t)
	create, err := newUnaddressedCreate(resolver, world.pin)
	if err != nil {
		t.Fatal(err)
	}
	created, err := executeUnaddressedCreate(t.Context(), resident, create)
	if err != nil {
		t.Fatal(err)
	}
	did, key := created["did_aw"].(string), created["did_key"].(string)
	// The team asks who signed for an agent, so the founder signs for it.
	people := seatBindingMembershipWorld{person: world.person, binding: seatBinding{
		Issuer: seatBindingIssuer{RegistryURL: world.pin, Domain: world.person.Domain},
	}}
	residentKey, err := awid.LoadSigningKey(filepath.Join(resident.Root, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RegisterIDCertificateAt(t.Context(), world.pin, people.issues(t, t.Context(), people.personHolder(t), did), awid.KeySigner(residentKey), nil, nil); err != nil {
		t.Fatalf("register the founder's signature for the resident: %v", err)
	}
	controller, err := orgcreate.OpenFounderController(world.home, world.domain)
	if err != nil {
		t.Fatal(err)
	}
	address, err := registry.RegisterAddressAt(t.Context(), world.pin, world.domain, "keeper", did, key, controller.Key)
	controller.Close()
	if err != nil || address == nil || address.DIDAW != did || address.CurrentDIDKey != key {
		t.Fatalf("prepare addressed subject: %+v, %v", address, err)
	}
	for _, custody := range []string{"controller.key", "founder.key"} {
		keyPath := filepath.Join(world.home, custody)
		if err := os.Rename(keyPath, keyPath+".held"); err != nil {
			t.Fatal(err)
		}
	}
	member := world.domain + "/keeper"
	admit := func(namespace, team, member string) (int, string) {
		var out, diagnostic bytes.Buffer
		status := runCLI([]string{"id", "team", "add-member", "--namespace", namespace, "--team", team,
			"--member", member, "--founder-home", world.home, "--json"}, &out, &diagnostic)
		return status, out.String() + diagnostic.String()
	}
	const register = "POST /v1/namespaces/{}/teams/{}/certificates"
	receipts.receiving(t)
	before := len(receipts.since(t, 0))
	status, out := admit(world.domain, "crew", member)
	var added teamAddMemberOutput
	if status != 0 || json.Unmarshal([]byte(out), &added) != nil || added.Status != "added" || added.TeamID != teamID || added.MemberAddress != member || added.CertificateID == "" {
		t.Fatalf("addressed founder admission: exit %d %s", status, out)
	}
	count := 0
	for _, request := range receipts.since(t, before) {
		if request == register {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("founder admission made %d registry certificate writes, want one", count)
	}
	fetch := func(want string) {
		t.Helper()
		var out, diagnostic bytes.Buffer
		status := runCLI([]string{"--identity-home", resident.Root, "id", "team", "fetch-cert", "--namespace", world.domain,
			"--team", "crew", "--cert-id", added.CertificateID, "--json"}, &out, &diagnostic)
		var fetched teamFetchCertOutput
		if status != 0 || json.Unmarshal(out.Bytes(), &fetched) != nil || fetched.Status != want || fetched.CertificateID != added.CertificateID || fetched.TeamID != teamID {
			t.Fatalf("resident fetch: exit %d %s %s", status, out.String(), diagnostic.String())
		}
	}
	fetch("installed")
	cert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(resident.Root, teamID)
	if err != nil || cert.CertificateID != added.CertificateID || cert.MemberDIDAW != did || cert.MemberDIDKey != key ||
		cert.MemberAddress != member || cert.IdentityScope != awid.IdentityModeGlobal || cert.Team != teamID {
		t.Fatalf("resident certificate: %+v, %v", cert, err)
	}
	if status, out := admit(world.domain, "crew", member); status == 0 || !strings.Contains(out, "already stands in the team as keeper") {
		t.Fatalf("repeat should retain the registry's refusal of a second certificate: exit %d %s", status, out)
	}
	fetch("already_installed")
	for _, test := range []struct{ namespace, team, member, want string }{
		{world.domain, "crew", world.person.Domain + "/keeper", "canonical --member"},
		{world.person.Domain, "crew", world.person.Domain + "/keeper", "founder_setup_conflict"},
		{world.domain, "unheld", member, "founder_team_mismatch"},
		{world.domain, "crew", world.domain + "/unregistered", "resolve member address"},
	} {
		before := len(receipts.since(t, 0))
		if status, out := admit(test.namespace, test.team, test.member); status == 0 || !strings.Contains(out, test.want) {
			t.Fatalf("admit %s to %s:%s: exit %d %s, want %s", test.member, test.team, test.namespace, status, out, test.want)
		}
		if slices.Contains(receipts.since(t, before), register) {
			t.Fatalf("refused admission tried to register a certificate for %s", test.member)
		}
	}
}

func TestIDTeamAddMemberFounderSelectionGuards(t *testing.T) {
	for _, marker := range agentRuntimeMarkers {
		t.Setenv(marker, "")
	}
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	base := []string{"id", "team", "add-member", "--namespace", "example.test", "--team", "crew",
		"--member", "example.test/keeper", "--founder-home", filepath.Join(canonicalDir(t), "absent"), "--json"}
	refuses := func(t *testing.T, args []string, want string) {
		t.Helper()
		var out, diagnostic bytes.Buffer
		if status := runCLI(args, &out, &diagnostic); status != 2 || !strings.Contains(out.String()+diagnostic.String(), want) {
			t.Fatalf("exit %d %s %s, want usage %q", status, out.String(), diagnostic.String(), want)
		}
	}
	for _, test := range []struct{ flag, want string }{
		{"--identity-home=/absent", "give no --identity-home"}, {"--registry=https://registry.example", "give no --identity-home"},
		{"--did=did:key:bad", "does not take --did"}, {"--did-aw=did:aw:bad", "does not take --did-aw"},
		{"--name=keeper", "does not take --name"}, {"--address=example.test/keeper", "does not take --address"},
		{"--local=false", "does not take --local"}, {"--global", "does not take --global"},
		{"--key-holder", "pass the admit effect with --expected-binding-file"},
	} {
		t.Run(test.flag, func(t *testing.T) {
			refuses(t, append(slices.Clone(base), test.flag), test.want)
		})
	}
	t.Setenv(standinghome.EnvVar, "/absent")
	refuses(t, base, "give no --identity-home")
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("CODEX_THREAD_ID", "worker")
	refuses(t, base, "an agent runtime cannot use the founder's team key")
}

// A team asks who signed for an agent when it admits it (product spec v1
// section 13; aweb-aegi.13): an addressed agent that nobody signed for is
// refused with the command its owner starts with, and nothing is signed. One
// that answers to a person is admitted. One whose chain ends in no person is
// admitted only once the organisation has turned off the rule that every
// agent answers to a person. A person is admitted as before.
func TestIDTeamAddMemberAsksWhoSignedForAnAgent(t *testing.T) {
	for _, marker := range agentRuntimeMarkers {
		t.Setenv(marker, "")
	}
	receipts := registryRequests{receipts: filepath.Join(canonicalDir(t), "requests.jsonl")}
	t.Setenv("AW_COMMAND_HTTP_RECEIPTS", receipts.receipts)
	org := foundOrg(t)
	org.createTeam(t, "crew")
	ctx, resolver, registry := t.Context(), org.stack.TXTResolver(), org.client(t)
	oldResolver := net.DefaultResolver
	net.DefaultResolver = zoneResolver(org.stack.zoneAddress())
	t.Cleanup(func() { net.DefaultResolver = oldResolver })

	people := seatBindingMembershipWorld{person: org.person, binding: seatBinding{
		Issuer: seatBindingIssuer{RegistryURL: org.pin, Domain: org.person.Domain},
	}}
	owner := people.personHolder(t)
	controller, err := orgcreate.OpenFounderController(org.home, org.domain)
	if err != nil {
		t.Fatal(err)
	}
	// The admission opens the founding's home itself, so the fixture lets go
	// of it once the subjects are registered.
	release := sync.OnceFunc(controller.Close)
	t.Cleanup(release)
	registered := func() idHolder {
		t.Helper()
		key := newKey(t)
		holder := idHolder{id: awid.ComputeStableID(key.Public().(ed25519.PublicKey)), didKey: didOf(key), key: key}
		if _, err := registry.RegisterIdentity(ctx, org.pin, holder.didKey, holder.id, key); err != nil {
			t.Fatal(err)
		}
		return holder
	}
	// rootSigned is a registered agent that the organisation's namespace
	// signed directly: its chain verifies and ends in no person.
	rootSigned := func() idHolder {
		t.Helper()
		holder := registered()
		evidence := idexchange.StatusAt(registry, resolver, org.pin).IDChainEvidence(ctx, nil, awid.IDChainSubject{ID: holder.id, DIDKey: holder.didKey}, org.domain)
		chain, err := awid.IssueIDChild(awconfig.IDIssuanceFileStore{Dir: filepath.Join(canonicalDir(t), "root-issuance")}, awid.IDChild{
			ID: holder.id, Domain: org.domain, Parent: map[string]any{"kind": "namespace", "id": org.domain}, Kind: "agent",
		}, nil, evidence, awid.KeySigner(controller.Key), time.Now())
		if err != nil {
			t.Fatalf("the root signs an agent: %v", err)
		}
		if _, err := registry.RegisterIDCertificateAt(ctx, org.pin, chain, awid.KeySigner(holder.key), nil, nil); err != nil {
			t.Fatalf("register the root-signed agent: %v", err)
		}
		return holder
	}
	subjects := map[string]idHolder{
		"unsigned": registered(), "owned": people.registeredUnder(t, ctx, owner), "rootsigned": rootSigned(), "person": owner,
	}
	for name, holder := range subjects {
		if _, err := registry.RegisterAddressAt(ctx, org.pin, org.domain, name, holder.id, holder.didKey, controller.Key); err != nil {
			t.Fatalf("register address %s: %v", name, err)
		}
	}
	release()

	const register = "POST /v1/namespaces/{}/teams/{}/certificates"
	receipts.receiving(t)
	admit := func(name string) (int, string, bool) {
		t.Helper()
		t.Setenv(standinghome.EnvVar, "")
		t.Setenv("AWEB_IDENTITY_HOME", "")
		before := len(receipts.since(t, 0))
		var out, diagnostic bytes.Buffer
		status := runCLI([]string{"id", "team", "add-member", "--namespace", org.domain, "--team", "crew",
			"--member", org.domain + "/" + name, "--founder-home", org.home, "--json"}, &out, &diagnostic)
		return status, out.String() + diagnostic.String(), slices.Contains(receipts.since(t, before), register)
	}
	refused := func(name, want string) {
		t.Helper()
		status, out, signed := admit(name)
		if status == 0 || signed || !strings.Contains(out, "agent_owner_missing") || !strings.Contains(out, want) {
			t.Fatalf("admitting %s: exit %d, certificate registered %v, %s\nwant agent_owner_missing naming %q", name, status, signed, out, want)
		}
	}
	admitted := func(name string) {
		t.Helper()
		if status, out, signed := admit(name); status != 0 || !signed {
			t.Fatalf("admitting %s: exit %d, certificate registered %v, %s", name, status, signed, out)
		}
	}

	inUse, _ := selectedFounder(t, org.foundedWorld)
	// An identity issuer with no _awid record has no controller to check the
	// chain against: the chain is not read at the address's registry instead.
	ownedAddress, _, err := registry.GetNamespaceAddressAt(ctx, org.pin, org.domain, "owned")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := registeredIDChain(ctx, withoutRecords{resolver, org.person.Domain}, registry, org.pin, ownedAddress); refusalCode(err) != "agent_identity_unverified" || !strings.Contains(err.Error(), "has no _awid record") {
		t.Fatalf("an issuer with no _awid record: %v", err)
	}

	// The same is asked of an agent named by its key with --address.
	byKey := func(team, name string) error {
		t.Helper()
		holder := subjects[name]
		_, err := addTeamMember(ctx, teamAddMemberRequest{
			Team: team, Namespace: org.domain, DID: holder.didKey, DIDAW: holder.id, Name: name, Global: true, Address: org.domain + "/" + name,
		}, resolver, founderTeamController(org.home, resolver))
		return err
	}
	receipts.receiving(t)
	before := len(receipts.since(t, 0))
	if err := byKey("main", "unsigned"); refusalCode(err) != "agent_owner_missing" || slices.Contains(receipts.since(t, before), register) {
		t.Fatalf("an unsigned agent admitted by its key: %v", err)
	}
	for _, name := range []string{"owned", "person"} {
		if err := byKey("main", name); err != nil {
			t.Fatalf("%s admitted by its key: %v", name, err)
		}
	}

	refused("unsigned", fmt.Sprintf("aweb id child invite --human %s --human-domain %s --kind agent --subject-id %s --recipient unsigned",
		inUse.ID, inUse.Domain, subjects["unsigned"].id))
	refused("rootsigned", "requires every agent to answer to a person")
	admitted("owned")
	admitted("person")

	org.define(t, "  admin: {}\n  main: {}\n  crew: {}\nrules:\n  every-agent-answers-to-a-person: false\n")
	if out, err := org.apply(t, org.home); err != nil {
		t.Fatalf("turn the rule off: %v\n%s", err, out)
	}
	admitted("rootsigned")
	refused("unsigned", "aweb id child invite --human")
}

// withoutRecords answers as base does, except that domain and the names under
// it have no TXT records.
type withoutRecords struct {
	base   awid.TXTResolver
	domain string
}

func (r withoutRecords) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if name == r.domain || strings.HasSuffix(name, "."+r.domain) {
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	return r.base.LookupTXT(ctx, name)
}
