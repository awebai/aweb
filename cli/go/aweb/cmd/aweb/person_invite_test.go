package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

// outsidePersonWorld is a real two-registry stack: the team's namespace and
// its team crew at the server's own registry, and a self-held person issued
// by another namespace, which a second registry serves. The person's ID, key
// and issuer are that other namespace's, and the team key's home has added
// the person to crew globally.
type outsidePersonWorld struct {
	op            serviceOperator
	person        personWorld
	certificateID string
}

func newOutsidePersonWorld(t *testing.T, ctx context.Context) outsidePersonWorld {
	t.Helper()
	t.Setenv("HOME", canonicalDir(t))
	idDomain, idKey := freshDomain(t), newKey(t)
	op := newServiceOperatorWith(t, ctx, "/api", "AW_COMMAND_STANDING=true",
		"AW_COMMAND_TEAM_REGISTRY_DOMAIN="+idDomain,
		"AW_COMMAND_TEAM_REGISTRY_CONTROLLER="+didOf(idKey))
	if op.stack.TeamRegistryURL == "" || awid.SameRegistryOrigin(op.stack.TeamRegistryURL, op.stack.RegistryURL) {
		t.Fatalf("the fixture serves no second registry: %+v", op.stack)
	}
	registry := awid.NewAWIDRegistryClient(op.stack.RegistryHTTPClient(t), op.stack.TXTResolver())
	if err := registry.Resolver.TrustRegistryOrigin(op.stack.TeamRegistryURL); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RegisterNamespaceAt(ctx, op.stack.TeamRegistryURL, idDomain, didOf(idKey), idKey); err != nil {
		t.Fatalf("register the person's namespace: %v", err)
	}
	person := registeredPerson(t, ctx, op.stack, op.stack.TeamRegistryURL, idDomain, idKey)
	added, err := executeTeamAddMember(ctx, resolvedHome(t, op.home), teamAddMemberRequest{
		Team: "crew", Namespace: op.domain, DID: person.Person.DIDKey, DIDAW: person.Person.StableID, Name: "bob", Global: true, Registry: op.pin(t),
	}, op.stack.TXTResolver())
	if err != nil {
		t.Fatalf("add the outside person to the team: %v", err)
	}
	return outsidePersonWorld{op: op, person: person, certificateID: added.CertificateID}
}

func (w outsidePersonWorld) atTerminal(show *bytes.Buffer) *personSelection {
	return &personSelection{
		ID: w.person.Person.StableID, Domain: w.person.Domain, Keychain: w.person.Keychain,
		Prompt:   func(string) ([]byte, error) { return []byte(personPassphrase), nil },
		Terminal: func() error { return nil },
		Show:     show,
	}
}

// A person whose ID another namespace issued, at another registry, accepts
// a team they were added to: their certificate is read at the team's
// registry, which the team's namespace names, while the person stays current
// at their own. The membership records the team's registry, and the person's
// ID, key, issuer and registry are unchanged.
func TestOutsidePersonAcceptsATeamAtAnotherRegistry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newOutsidePersonWorld(t, ctx)
	before := *w.person.Person

	out, err := executePersonInstallCert(ctx, w.atTerminal(&bytes.Buffer{}), w.op.domain, "crew", w.certificateID, w.op.pin(t), false, w.op.stack.TXTResolver())
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	if out.Status != "installed" || out.TeamID != w.op.teamID || out.CertificateID != w.certificateID || out.Alias != "bob" {
		t.Fatalf("output %+v", out)
	}
	dir, err := awconfig.HumanRecordDir(w.person.Domain, w.person.Person.StableID)
	if err != nil {
		t.Fatal(err)
	}
	state, err := awconfig.LoadTeamStateFromIdentityHome(dir)
	if err != nil {
		t.Fatal(err)
	}
	membership := state.Membership(w.op.teamID)
	if membership == nil || membership.RegistryURL != w.op.pin(t) {
		t.Fatalf("recorded membership %+v, want the team's registry %s", membership, w.op.pin(t))
	}
	after, err := awconfig.LoadHumanRecord(w.person.Domain, w.person.Person.StableID)
	if err != nil {
		t.Fatal(err)
	}
	if after.StableID != before.StableID || after.DIDKey != before.DIDKey || after.Domain != before.Domain || after.RegistryURL != before.RegistryURL {
		t.Fatalf("the person changed: %+v, was %+v", after, before)
	}
}

// Where the person reads their certificate is the team's registry, and only
// one the team's namespace allows: with no registry given, an outside
// person's own registry holds no certificate of the team, and a given
// registry the team's namespace record does not name is refused before any
// read. Neither writes the person's record.
func TestOutsidePersonAcceptNeedsTheTeamsRegistry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newOutsidePersonWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()
	dir, err := awconfig.HumanRecordDir(w.person.Domain, w.person.Person.StableID)
	if err != nil {
		t.Fatal(err)
	}
	held := treeOf(t, dir)

	if _, err := executePersonInstallCert(ctx, w.atTerminal(&bytes.Buffer{}), w.op.domain, "crew", w.certificateID, "", false, resolver); err == nil || !strings.Contains(err.Error(), "Certificate not found") {
		t.Fatalf("no registry given: %v, want the person's own registry to hold no certificate of the team", err)
	}
	if !reflect.DeepEqual(treeOf(t, dir), held) {
		t.Fatal("a refused accept wrote the person's record")
	}

	// The person's own namespace record names the second registry; a team
	// there read at the first is refused before any request.
	show := &bytes.Buffer{}
	_, err = executePersonInstallCert(ctx, w.atTerminal(show), w.person.Domain, "crew", w.certificateID, w.op.pin(t), false, resolver)
	if err == nil || !strings.Contains(err.Error(), "not the given "+w.op.pin(t)) {
		t.Fatalf("a registry the record does not name: %v", err)
	}
	if show.Len() != 0 {
		t.Fatalf("the person was asked to sign before the refusal: %q", show.String())
	}
	if !reflect.DeepEqual(treeOf(t, dir), held) {
		t.Fatal("a refused accept wrote the person's record")
	}
}

// --registry names the team's registry for a person's fetch; a home's fetch
// reads only its own pin, so the flag without --human is usage.
func TestFetchCertRegistryNeedsAPerson(t *testing.T) {
	home := filepath.Join(canonicalDir(t), "home")
	var stdout, stderr bytes.Buffer
	exit := runCLI([]string{"--identity-home", home, "id", "team", "fetch-cert", "--namespace", "example.com", "--team", "crew", "--cert-id", "c1", "--registry", "https://registry.example.com", "--json"}, &stdout, &stderr)
	if exit != 2 || !strings.Contains(stdout.String()+stderr.String(), "it needs --human") {
		t.Fatalf("exit %d, stdout %q, stderr %q", exit, stdout.String(), stderr.String())
	}
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Fatalf("the refused fetch made the home: %v", err)
	}
}
