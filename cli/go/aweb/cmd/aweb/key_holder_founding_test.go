package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// heldFounding is an organisation whose namespace key its key holder keeps,
// founded from its founder's computer: the holder's world, the founding's
// options and what the founding answered.
type heldFounding struct {
	*holderWorld
	Options orgcreate.Options
	Created orgcreate.Result
	Client  *awid.RegistryClient
}

// prepareHeldFounding prepares the founding of the holder's organisation on
// the founder's computer, as `aweb org prepare --root-domain D --holder URL`
// does: nothing is asked of the holder yet but what it says of itself.
func prepareHeldFounding(t *testing.T, ctx context.Context, w *holderWorld, service string) (orgcreate.Options, orgcreate.Result) {
	t.Helper()
	resolver := w.Stack.TXTResolver()
	client, err := registrysel.Client(resolver, w.Stack.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	o := orgcreate.Options{Domain: w.Domain, Name: "acme", MemberName: "alice", Directory: canonicalDir(t), Registry: w.Stack.RegistryURL, Resolver: resolver, Client: client, Service: service}
	if o, err = orgcreate.AtHolder(ctx, o, w.Holder.Origin); err != nil {
		t.Fatalf("read the holder: %v", err)
	}
	o.Serve = func(ctx context.Context, out *orgcreate.Result) error {
		return serveFounding(ctx, out, o.Service, resolver)
	}
	prepared, err := orgcreate.Prepare(o)
	if err != nil {
		t.Fatalf("prepare the founding: %v", err)
	}
	return o, prepared
}

// newHeldFounding founds the holder's organisation: the founder prepares,
// the holder's operator names them, and the founder creates it, with its teams
// at the world's service when served is set.
func newHeldFounding(t *testing.T, ctx context.Context, served bool) *heldFounding {
	t.Helper()
	w := newHolderWorld(t, ctx)
	w.Holder.serve(t)
	service := ""
	if served {
		service = w.Stack.ServerURL
	}
	o, prepared := prepareHeldFounding(t, ctx, w, service)
	w.Holder.nameFounder(t, prepared.FounderID, prepared.FounderKey)
	created, err := orgcreate.Create(ctx, o)
	if err != nil || created.Status != "created" {
		t.Fatalf("found the organisation: %+v, %v", created, err)
	}
	return &heldFounding{holderWorld: w, Options: o, Created: created, Client: o.Client}
}

// An organisation whose namespace key its key holder keeps is founded from
// its founder's computer as any other is, and ends as one whose key is on
// that computer ends: the same first record, the founder in admin and main
// under their address, both teams served by keys the founder holds
// (docs/human-approval-architecture.md, "The key holder"). The holder
// answers nobody until its operator names the founder, and the founder's
// computer never holds the namespace key.
func TestAnOrganisationIsFoundedThroughItsHolder(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newHolderWorld(t, ctx)
	w.Holder.serve(t)
	registry := w.Stack.RegistryURL
	o, prepared := prepareHeldFounding(t, ctx, w, w.Stack.ServerURL)
	if prepared.Holder != w.Holder.Origin || prepared.FounderID == "" || prepared.DNS.Value == "" {
		t.Fatalf("prepare answered %+v", prepared)
	}

	// Until the operator names her, the holder does nothing for Alice.
	refused, err := orgcreate.Create(ctx, o)
	var refusal *orgcreate.Error
	if !errors.As(err, &refusal) || refusal.Code != "not_the_founder" {
		t.Fatalf("an unnamed founder: %+v, %v", refused, err)
	}
	if _, _, err := o.Client.GetNamespaceAt(ctx, registry, w.Domain); err == nil {
		t.Fatal("the namespace was registered for an unnamed founder")
	}
	w.Holder.nameFounder(t, prepared.FounderID, prepared.FounderKey)

	created, err := orgcreate.Create(ctx, o)
	if err != nil || created.Status != "created" || created.Service == "" {
		t.Fatalf("found the organisation: %+v, %v", created, err)
	}
	if again, err := orgcreate.Create(ctx, o); err != nil || again.Status != "created" {
		t.Fatalf("a second run: %+v, %v", again, err)
	}

	namespace, _, err := o.Client.GetNamespaceAt(ctx, registry, w.Domain)
	if err != nil || namespace.ControllerDID != w.Holder.DIDKey {
		t.Fatalf("the namespace is %+v, %v", namespace, err)
	}
	record, err := awid.DecodeOrganisationRecord(namespace.OrganisationRecord)
	if err != nil {
		t.Fatal(err)
	}
	if err := awid.VerifyOrganisationRecord(record, w.Domain, registry, w.Holder.DIDKey); err != nil {
		t.Fatalf("the published record: %v", err)
	}
	got, _ := awid.CanonicalJSONValue(record["record"])
	want, _ := awid.CanonicalJSONValue(orgcreate.InitialOrganisationRecord(w.Domain, registry, true))
	if got == "" || got != want {
		t.Fatalf("the record is %s, and a founding with its own key makes %s", got, want)
	}
	addresses, err := o.Client.ListDIDAddressesAt(ctx, registry, prepared.FounderID)
	if err != nil || len(addresses) != 1 || addresses[0].Domain != w.Domain || addresses[0].Name != "alice" {
		t.Fatalf("Alice's addresses are %+v, %v", addresses, err)
	}

	// The team keys are Alice's; the namespace key never was.
	home := created.KeysDirectory
	if _, err := os.Stat(filepath.Join(home, "controller.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the founder home's controller.key: %v", err)
	}
	for _, path := range []string{filepath.Join(home, "founder.key"), filepath.Join(home, "admin.key"), standinghome.TeamKeyPath(home, w.Domain, orgcreate.MainTeam)} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("the founder home's %s: %v", filepath.Base(path), err)
		}
	}
	for _, team := range []string{"admin", orgcreate.MainTeam} {
		act, err := o.Client.GetTeamKeyAct(ctx, registry, w.Domain, team)
		if err != nil || act == nil {
			t.Fatalf("the key act of %s: %+v, %v", team, act, err)
		}
	}

	// Alice is connected in main, as after any founding with a service.
	selected, err := loadHumanParent(w.Domain, prepared.FounderID)
	if err != nil {
		t.Fatal(err)
	}
	main := awid.BuildTeamID(w.Domain, orgcreate.MainTeam)
	membership, err := readPersonMembership(selected, main)
	if err != nil {
		t.Fatalf("Alice's membership of main: %v", err)
	}
	if membership.cert.MemberAddress != w.Domain+"/alice" {
		t.Fatalf("Alice's certificate of main names %q", membership.cert.MemberAddress)
	}

	// Ending an ID is the holder's operator's act: the founder's computer is
	// told so by name, before anything is signed.
	if _, err := executeIDRevoke(ctx, home, w.Domain, prepared.FounderID, nil, w.Stack.TXTResolver()); refusalCode(err) != "namespace_key_at_holder" {
		t.Fatalf("revoking from the founder home: %v", err)
	}
}

// A founding whose key is with a holder changes its record as an admin: the
// holder signs and publishes what the founder's computer applies.
func TestAHeldOrganisationAppliesItsRecordThroughItsHolder(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newHeldFounding(t, ctx, false)
	registry := w.Stack.RegistryURL
	changed := orgcreate.InitialOrganisationRecord(w.Domain, registry, true)
	teams := changed["teams"].([]any)
	teams[1].(map[string]any)["operations"] = []any{"teams.create"}
	checked := false
	if err := orgcreate.Apply(ctx, w.Created.KeysDirectory, w.Domain, w.Client, changed, func() error { checked = true; return nil }); err != nil || !checked {
		t.Fatalf("apply: %v (checked %v)", err, checked)
	}
	namespace, _, err := w.Client.GetNamespaceAt(ctx, registry, w.Domain)
	if err != nil {
		t.Fatal(err)
	}
	record, err := awid.DecodeOrganisationRecord(namespace.OrganisationRecord)
	if err != nil || awid.VerifyOrganisationRecord(record, w.Domain, registry, w.Holder.DIDKey) != nil {
		t.Fatalf("the applied record: %+v, %v", record, err)
	}
	got, _ := awid.CanonicalJSONValue(record["record"])
	want, _ := awid.CanonicalJSONValue(changed)
	if got != want {
		t.Fatalf("the record is %s after applying %s", got, want)
	}

	// Creating teams is main's now, and Alice is in main: the holder
	// registers a team under the key her computer made, and a second run
	// finds it made. Her own admission to it, the new team key's act, reads
	// her registry from DNS and is not run in this world.
	resolver, home := w.Stack.TXTResolver(), w.Created.KeysDirectory
	registered := func(ctx context.Context, domain string) (teamCreator, error) {
		creator, err := founderTeamCreator(home, resolver)(ctx, domain)
		creator.admit = nil
		return creator, err
	}
	for range 2 {
		made, err := createTeam(ctx, idTeamCreateRequest{Name: "crew", Namespace: w.Domain, Resolver: resolver}, registered)
		if err != nil || made.Status != "created" || made.TeamID != awid.BuildTeamID(w.Domain, "crew") {
			t.Fatalf("create a team: %+v, %v", made, err)
		}
		if _, err := os.Stat(made.TeamKeyPath); err != nil {
			t.Fatalf("the key of crew: %v", err)
		}
	}
	act, err := w.Client.GetTeamKeyAct(ctx, registry, w.Domain, "crew")
	if err != nil || act == nil {
		t.Fatalf("the key act of crew: %+v, %v", act, err)
	}

	// The delivery origin is the namespace's, so the holder sets it for an
	// admin.
	origin := "https://mail.example.test"
	set, err := executeIDNamespaceSetDeliveryOrigin(ctx, standinghome.Home{}, idNamespaceSetDeliveryOriginRequest{Domain: w.Domain, Origin: origin, FounderHome: home, Resolver: resolver})
	if err != nil || set.Status != "updated" {
		t.Fatalf("set the delivery origin: %+v, %v", set, err)
	}
	namespace, _, err = w.Client.GetNamespaceAt(ctx, registry, w.Domain)
	if err != nil || namespace.DefaultDeliveryOrigin != origin {
		t.Fatalf("the delivery origin is %+v, %v", namespace, err)
	}
}

// A permanent agent of an organisation whose key its key holder keeps is made
// by the command that makes one with the key at hand: the agent's key signs
// the claim, the holder countersigns it for an admin, and the registry has the
// ID and the address together. The holder issues the agent no ID: the person it
// answers to does, as for any agent (docs/human-approval-architecture.md, "The
// key holder").
func TestAPermanentAgentIsMadeThroughTheHolder(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newHeldFounding(t, ctx, false)
	resolver, registry, home := w.Stack.TXTResolver(), w.Stack.RegistryURL, w.Created.KeysDirectory
	destination := freshHome(t)
	request := idCreateRequest{Name: "keeper", Domain: w.Domain, FounderHome: home, Resolver: resolver}

	// Interrupted after the registry took the claim, it goes on from there.
	stop := errors.New("interrupted after the claim")
	afterIDCreateClaim = func() error { return stop }
	t.Cleanup(func() { afterIDCreateClaim = nil })
	if _, err := executeIDCreate(ctx, destination, request); !errors.Is(err, stop) {
		t.Fatalf("the interrupted create: %v", err)
	}
	afterIDCreateClaim = nil
	claimed, _, err := w.Client.GetNamespaceAddressAt(ctx, registry, w.Domain, "keeper")
	if err != nil {
		t.Fatal(err)
	}
	created, err := executeIDCreate(ctx, destination, request)
	if err != nil || created.Address != w.Domain+"/keeper" || created.DIDAW != claimed.DIDAW || created.DIDKey != claimed.CurrentDIDKey || created.ControllerDID != w.Holder.DIDKey {
		t.Fatalf("create the agent: %+v, %v; the registry has %+v", created, err, claimed)
	}

	// An agent that answers to nobody is not the holder's to issue.
	root := issuerSelection{Home: resolvedHome(t, destination.Root), Root: &rootSelection{Domain: w.Domain}}
	if _, err := selectChildIssuer(ctx, root, resolver); refusalCode(err) != "namespace_key_at_holder" || !strings.Contains(err.Error(), "have a person issue it") {
		t.Fatalf("issuing as the root: %v", err)
	}

	// A name that a person has is refused, and the home is as it was.
	taken := freshHome(t)
	if _, err := executeIDCreate(ctx, taken, idCreateRequest{Name: "alice", Domain: w.Domain, FounderHome: home, Resolver: resolver}); err == nil || !strings.Contains(err.Error(), "already") {
		t.Fatalf("an agent under Alice's name: %v", err)
	}

	// The agent has an ID and an address, and answers to nobody yet: Alice
	// issues its ID with her own key.
	agent := awid.IDChainSubject{ID: created.DIDAW, DIDKey: created.DIDKey}
	answersToAlice := func() bool {
		t.Helper()
		status, err := pinnedStatus(ctx, resolver, w.Domain, registry)
		if err != nil {
			t.Fatal(err)
		}
		verdict := awid.CheckIDChain(nil, agent, status.IDChainEvidence(ctx, nil, agent, w.Domain), w.Domain)
		return verdict.IdentityValid != nil && *verdict.IdentityValid && verdict.HumanID != nil && *verdict.HumanID == w.Created.FounderID
	}
	if answersToAlice() {
		t.Fatal("the holder issued the agent an ID")
	}
	alice := issuerSelection{Person: &personSelection{ID: w.Created.FounderID, Domain: w.Domain, Terminal: func() error { return nil }, Confirm: func(string) (bool, error) { return true, nil }, Show: io.Discard}}
	invite, err := executeIDChildInvite(ctx, alice, idChildInviteRequest{Kind: "agent", Recipient: "keeper", SubjectID: created.DIDAW, Expires: time.Hour, Resolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	agentHome := resolvedHome(t, destination.Root)
	asked, payload, err := executeIDParentRequest(agentHome, idParentRequestInput{InvitationID: invite.InvitationID, Parent: w.Created.FounderID, Domain: w.Domain})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeIDChildReceive(ctx, alice, payload, resolver); err != nil {
		t.Fatal(err)
	}
	response, err := executeIDChildApprove(ctx, alice, asked.RequestID, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if imported, err := executeIDParentImport(ctx, agentHome, response, idParentImportInput{Domain: w.Domain, Resolver: resolver}); err != nil || imported.Registration != "registered" {
		t.Fatalf("the agent's ID: %+v, %v", imported, err)
	}
	if !answersToAlice() {
		t.Fatal("the agent does not answer to Alice")
	}
}
