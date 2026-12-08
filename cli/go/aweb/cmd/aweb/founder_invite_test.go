package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
)

// foundedWorld is a real stack with an own-domain organisation founded on it
// (orgcreate.Prepare, the operator's published _awid record,
// orgcreate.Create): its founder home holds the retained admin team key of
// admin:<domain>, and no standing home holds it. The founding is at the
// stack's DNS-named registry (team-registry.test), since an _awid record may
// not name a loopback origin; a self-held person whose ID another namespace
// issued is registered at the same registry.
type foundedWorld struct {
	stack  realStack
	domain string
	home   string
	pin    string
	person personWorld
}

func newFoundedWorld(t *testing.T, ctx context.Context) foundedWorld {
	t.Helper()
	t.Setenv("HOME", canonicalDir(t))
	domain := freshDomain(t)
	record := filepath.Join(canonicalDir(t), "awid-record.txt")
	idDomain, idKey := freshDomain(t), newKey(t)
	stack := startRealStack(t, ctx, domain, "", "",
		"AW_COMMAND_DNS_RECORD_FILE="+record,
		"AW_COMMAND_STANDING=true",
		"AW_COMMAND_TEAM_REGISTRY_DOMAIN="+idDomain,
		"AW_COMMAND_TEAM_REGISTRY_CONTROLLER="+didOf(idKey))
	trustStackRegistry(t, stack)
	pin, err := awid.CanonicalRegistryServerOrigin(stack.TeamRegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	resolver := stack.TXTResolver()
	client := awid.NewAWIDRegistryClient(stack.RegistryHTTPClient(t), resolver)
	if err := client.TrustRegistryOrigin(pin); err != nil {
		t.Fatal(err)
	}
	directory := canonicalDir(t)
	options := orgcreate.Options{Domain: domain, Name: "acme", Directory: directory, Registry: pin, Resolver: resolver, Client: client}
	prepared, err := orgcreate.Prepare(options)
	if err != nil {
		t.Fatalf("prepare the founding: %v", err)
	}
	published := publishedRecordStack{realStack: stack, domain: domain, file: record}
	published.publish(t, ctx, prepared.DNS.Value)
	created, err := orgcreate.Create(ctx, options)
	if err != nil {
		t.Fatalf("found the organisation: %v (code %s)", err, created.Code)
	}
	if created.AdminTeamID != awid.BuildTeamID(domain, "admin") {
		t.Fatalf("the founding answered %+v", created)
	}

	if _, err := client.RegisterNamespaceAt(ctx, stack.TeamRegistryURL, idDomain, didOf(idKey), idKey); err != nil {
		t.Fatalf("register the person's namespace: %v", err)
	}
	person := registeredPerson(t, ctx, stack, stack.TeamRegistryURL, idDomain, idKey)
	home := filepath.Join(directory, ".aweb-founder", domain)
	return foundedWorld{stack: stack, domain: domain, home: home, pin: pin, person: person}
}

// An own-domain founding's home invites a person into its admin team with
// the team key it retained, through the one invite path: the person, whose
// ID another namespace issued, is resolved at their own issuer, their
// certificate for exactly that ID and key is registered at the founding's
// registry, and the person joins with it, active.
func TestFounderHomeInvitesAPersonIntoItsAdminTeam(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	teamID := awid.BuildTeamID(w.domain, "admin")

	invited, err := inviteToTeam(ctx, teamInviteRequest{
		Recipient: w.person.Person.StableID, HumanDomain: w.person.Domain, Team: teamID, Name: "bob",
	}, resolver, founderTeamController(w.home, resolver))
	if err != nil {
		t.Fatalf("invite from the founder home: %v", err)
	}
	if invited.TeamID != teamID || invited.MemberDIDAW != w.person.Person.StableID || invited.MemberDIDKey != w.person.Person.DIDKey {
		t.Fatalf("invite answered %+v", invited)
	}
	joined, err := executeTeamJoin(ctx, personTerminal(w.person), invited.Invitation, resolver)
	if err != nil || joined.Status != "joined" || joined.Membership != "active" || joined.TeamID != teamID {
		t.Fatalf("join: %+v, %v", joined, err)
	}
	for _, name := range []string{"controller.key", "founder.key"} {
		if _, err := os.Stat(filepath.Join(w.home, name)); err != nil {
			t.Fatalf("the founder home's %s: %v", name, err)
		}
	}
}

// The founder home authorises only its own admin team: another team of the
// domain is refused before anything is read about the person or signed.
func TestFounderHomeInvitesOnlyIntoItsAdminTeam(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	_, err := inviteToTeam(ctx, teamInviteRequest{
		Recipient: w.person.Person.StableID, HumanDomain: w.person.Domain, Team: awid.BuildTeamID(w.domain, "crew"), Name: "bob",
	}, resolver, founderTeamController(w.home, resolver))
	if err == nil || !strings.Contains(err.Error(), "admin team") {
		t.Fatalf("another team from the founder home: %v", err)
	}
	dir, err := awconfig.HumanRecordDir(w.person.Domain, w.person.Person.StableID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "teams.yaml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the person holds memberships after a refused invite: %v", err)
	}
}

// --founder-home selects the founding's authority and nothing else: with
// --identity-home or --registry it is usage, before anything is read.
func TestTeamInviteFounderHomeIsItsOwnSource(t *testing.T) {
	home := canonicalDir(t)
	for name, extra := range map[string][]string{
		"--identity-home": {"--identity-home", filepath.Join(home, "standing")},
		"--registry":      {"--registry", "https://registry.example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			args := append([]string{"team", "invite", "did:aw:2QGJhhh3Q5Q2sNVvfsdenRfVLotM", "--human-domain", "people.example", "--name", "bob",
				"--team", "admin:acme.example", "--founder-home", filepath.Join(home, "founder"), "--json"}, extra...)
			if exit := runCLI(args, &stdout, &stderr); exit != 2 || !strings.Contains(stdout.String(), "--founder-home") {
				t.Fatalf("exit %d, stdout %s, stderr %s", exit, stdout.String(), stderr.String())
			}
		})
	}
}

// The founder home's retained admin key is authority only while it is the
// team's current key: after the namespace controller rotates admin:<domain>
// to another key, the invite is refused at registration, and no invitation
// is answered.
func TestFounderHomeInviteIsRefusedAfterTheAdminKeyRotates(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	teamID := awid.BuildTeamID(w.domain, "admin")
	authority, err := orgcreate.OpenFounderTeamAuthority(w.home, teamID)
	if err != nil {
		t.Fatal(err)
	}
	retained := didOf(authority.Key)
	authority.Close()
	controller, err := orgcreate.LoadProtectedKey(filepath.Join(w.home, "controller.key"))
	if err != nil {
		t.Fatalf("the founding's controller key: %v", err)
	}
	rotateTeamKeyAtRegistry(t, w.stack, w.pin, w.domain, "admin", retained, didOf(newKey(t)), controller)

	invited, err := inviteToTeam(ctx, teamInviteRequest{
		Recipient: w.person.Person.StableID, HumanDomain: w.person.Domain, Team: teamID, Name: "bob",
	}, resolver, founderTeamController(w.home, resolver))
	if err == nil || !strings.Contains(err.Error(), "register certificate") || !strings.Contains(err.Error(), "403") ||
		invited.Invitation != "" || invited.CertificateID != "" {
		t.Fatalf("invite with the rotated-out admin key: %+v, %v; want the registry's refusal of the registration and no invitation", invited, err)
	}
}

// selectedFounder is the founded world's founder as the retained selection
// names them, with the invitation that names their installed admin
// membership.
func selectedFounder(t *testing.T, w foundedWorld) (personlocal.Selection, string) {
	t.Helper()
	selection, err := personlocal.Selected()
	if err != nil || selection.Kind != "founder" || selection.Domain != w.domain {
		t.Fatalf("the founding's selection: %+v, %v", selection, err)
	}
	dir, err := awconfig.HumanRecordDir(selection.Domain, selection.ID)
	if err != nil {
		t.Fatal(err)
	}
	teamID := awid.BuildTeamID(w.domain, "admin")
	cert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(dir, teamID)
	if err != nil {
		t.Fatalf("the founder's installed admin certificate: %v", err)
	}
	invitation, err := encodeTeamInvitation(teamInvitation{V: 1, TeamID: teamID, RegistryURL: w.pin, CertificateID: cert.CertificateID, MemberDIDAW: selection.ID, MemberDomain: selection.Domain})
	if err != nil {
		t.Fatal(err)
	}
	return selection, invitation
}

// noKeychain is the person as --human selects them, with no terminal and a
// keychain prompt the test fails if it is ever asked.
func noKeychain(t *testing.T, id, domain string, show *bytes.Buffer) *personSelection {
	return &personSelection{
		ID: id, Domain: domain, Show: show,
		Terminal: func() error { return errors.New("no terminal here") },
		Prompt: func(string) ([]byte, error) {
			t.Error("the keychain was asked for a passphrase")
			return nil, errors.New("no keychain")
		},
	}
}

// A person the retained selection names exactly signs through that
// custody, the founder's protected original here, with no terminal and no
// keychain: the founder reads their installed admin membership through join,
// already joined and active, and every signature is described to them.
func TestSelectedFounderJoinsThroughTheirRetainedCustody(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	selection, invitation := selectedFounder(t, w)
	show := &bytes.Buffer{}

	out, err := executeTeamJoin(ctx, noKeychain(t, selection.ID, selection.Domain, show), invitation, w.stack.TXTResolver())
	if err != nil || out.Status != "already_joined" || out.Membership != "active" || out.MemberDIDAW != selection.ID {
		t.Fatalf("the selected founder's join: %+v, %v", out, err)
	}
	if !strings.Contains(show.String(), "Sign as "+selection.ID+" to signature 1: ") {
		t.Fatalf("the founder was not told what they sign: %q", show.String())
	}
}

// Selected custody that cannot open refuses: the command never falls back to
// the keychain for the person the selection names.
func TestSelectedCustodyRefusesWithoutTheKeychain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	selection, invitation := selectedFounder(t, w)
	if err := os.Chmod(w.home, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(w.home, 0o700) })

	if _, err := executeTeamJoin(ctx, noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{}), invitation, w.stack.TXTResolver()); err == nil || strings.Contains(err.Error(), "no terminal here") {
		t.Fatalf("an unopenable selected custody: %v; want its refusal, not a keychain attempt", err)
	}
}
