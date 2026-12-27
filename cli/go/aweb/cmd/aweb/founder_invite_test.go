package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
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
	// directory holds the aweb-org.yaml that the founding wrote.
	directory string
	pin       string
	person    personWorld
	// founding is what the founding asked the registry, when its requests
	// are kept.
	founding []string
}

func newFoundedWorld(t *testing.T, ctx context.Context, env ...string) foundedWorld {
	t.Helper()
	return newFoundedWorldIn(t, ctx, "", env...)
}

// newFoundedWorldIn is newFoundedWorld with the founding's home at founder.
func newFoundedWorldIn(t *testing.T, ctx context.Context, founder string, env ...string) foundedWorld {
	t.Helper()
	world, options, published, prepared := prepareFoundingWorld(t, ctx, founder, env...)
	published.publish(t, ctx, prepared.DNS.Value)
	asked := registryRequests{receipts: os.Getenv("AW_COMMAND_HTTP_RECEIPTS")}
	before := len(asked.since(t, 0))
	created, err := orgcreate.Create(ctx, options)
	world.founding = asked.since(t, before)
	if err != nil {
		t.Fatalf("found the organisation: %v (code %s)", err, created.Code)
	}
	if created.AdminTeamID != awid.BuildTeamID(world.domain, "admin") {
		t.Fatalf("the founding answered %+v", created)
	}
	return world
}

// foundingHome, when set, is the home a founding uses in place of a fresh
// one: the installed unit witness founds in the login's own home, where the
// service manager runs the unit.
var foundingHome string

// foundingTrust, when set, is given the stack's CA before the founding's first
// request: where the platform's own verifier reads no environment, the witness
// adds it to the machine's trust.
var foundingTrust func(caFile string)

func prepareFoundingWorld(t *testing.T, ctx context.Context, founder string, env ...string) (foundedWorld, orgcreate.Options, publishedRecordStack, orgcreate.Result) {
	t.Helper()
	if foundingHome != "" {
		t.Setenv("HOME", foundingHome)
	} else {
		t.Setenv("HOME", canonicalDir(t))
	}
	domain := freshDomain(t)
	record := filepath.Join(canonicalDir(t), "awid-record.txt")
	// The person's namespace is under a public suffix, so the registry finds
	// its _awid record from a namespace one label below it, as it finds a
	// hosted service's from an organisation made under the service's domain.
	idDomain, idKey := strings.TrimSuffix(freshDomain(t), ".test")+".example.org", newKey(t)
	// The server is named by host, as a team's service registration needs,
	// mounted under /api, and requires member standing on ordinary requests.
	stack := startRealStack(t, ctx, domain, "", "", append([]string{
		"AW_COMMAND_DNS_RECORD_FILE=" + record,
		"AW_COMMAND_SERVER_HOST=localhost", "AW_COMMAND_SERVER_MOUNT=/api", "AWEB_MEMBER_STANDING=true",
		// One registry for the founding, its people and its server: the
		// founding is at the DNS-named registry, so the server's is too.
		"AW_COMMAND_SERVER_REGISTRY=team",
		"AW_COMMAND_STANDING=true",
		"AW_COMMAND_TEAM_REGISTRY_DOMAIN=" + idDomain,
		"AW_COMMAND_TEAM_REGISTRY_CONTROLLER=" + didOf(idKey)}, env...)...)
	if foundingTrust != nil {
		foundingTrust(stack.RegistryCAFile)
	}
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
	options := orgcreate.Options{Domain: domain, Name: "acme", MemberName: "founder", Home: founder, Directory: directory, Registry: pin, Resolver: resolver, Client: client}
	prepared, err := orgcreate.Prepare(options)
	if err != nil {
		t.Fatalf("prepare the founding: %v", err)
	}
	published := publishedRecordStack{realStack: stack, domain: domain, file: record}

	if _, err := client.RegisterNamespaceAt(ctx, stack.TeamRegistryURL, idDomain, didOf(idKey), idKey); err != nil {
		t.Fatalf("register the person's namespace: %v", err)
	}
	person := registeredPerson(t, ctx, stack, stack.TeamRegistryURL, idDomain, idKey)
	home := prepared.KeysDirectory
	return foundedWorld{stack: stack, domain: domain, home: home, directory: directory, pin: pin, person: person}, options, published, prepared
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

// The founder home removes a member of its admin team, and of no other.
func TestFounderHomeRemovesAMemberOfItsAdminTeam(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	teamID := awid.BuildTeamID(w.domain, "admin")
	invited, err := inviteToTeam(ctx, teamInviteRequest{
		Recipient: w.person.Person.StableID, HumanDomain: w.person.Domain, Team: teamID, Name: "bob",
	}, resolver, founderTeamController(w.home, resolver))
	if err != nil {
		t.Fatal(err)
	}
	remove := func(team string) (teamRemoveMemberOutput, error) {
		return removeTeamMember(ctx, teamRemoveMemberRequest{Team: team, Namespace: w.domain, CertificateID: invited.CertificateID}, founderTeamController(w.home, resolver), resolver)
	}

	if out, err := remove("crew"); err == nil || !strings.Contains(err.Error(), "admin team") {
		t.Fatalf("another team's member: %+v, %v", out, err)
	}
	if out, err := remove("admin"); err != nil || !reflect.DeepEqual(out, teamRemoveMemberOutput{Status: "revoked", TeamID: teamID, CertificateID: invited.CertificateID}) {
		t.Fatalf("remove: %+v, %v", out, err)
	}
	if out, err := remove("admin"); err != nil || out.Status != "already_revoked" {
		t.Fatalf("remove again: %+v, %v", out, err)
	}
	if joined, err := executeTeamJoin(ctx, personTerminal(w.person), invited.Invitation, resolver); err == nil && joined.Membership == "active" {
		t.Fatalf("the removed member joined: %+v", joined)
	}
}

// The founder home authorises only a team whose key it keeps: another team
// of the domain is refused before anything is read about the person or signed.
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
// to another key, the invite is refused before any member certificate is
// issued: the registry no longer pins the retained key, which the key's own
// signed team read establishes (checkPinnedTeamKey). No invitation is
// answered.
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
	if err == nil || !strings.Contains(err.Error(), "is not the team key the registry pins") ||
		invited.Invitation != "" || invited.CertificateID != "" {
		t.Fatalf("invite with the rotated-out admin key: %+v, %v; want the pinned-key refusal and no invitation", invited, err)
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

// A team is hosted when the person signed in at a hosted service and the
// team's organisation is one label under the domain it issues IDs under.
func TestSelectedExportSaysAHostedServicesTeamIsHosted(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	// The service makes organisations under hosted.example; hers is alice's.
	signIn, err := founderauth.Open(founderauth.Options{Origin: "https://cloud.example.test", Address: "alice@example.test", Registry: "https://registry.example.test", IssuerDomain: "hosted.example"})
	if err != nil {
		t.Fatal(err)
	}
	selection := signIn.Selection()
	signIn.Close()
	selection.ID, selection.Domain = "did:aw:example", "alice.hosted.example"
	if err := personlocal.Select(selection); err != nil {
		t.Fatal(err)
	}
	for domain, hosted := range map[string]bool{"acme.hosted.example": true, "hosted.example": false, "a.acme.hosted.example": false, "acme.example": false, "acmehosted.example": false} {
		_, person, err := selectedExport(t.Context(), noKeychain(t, "", "", &bytes.Buffer{}), domain, "admin", "cert-1")
		if err != nil || person == nil || person.HostedTeam != hosted || person.FounderHome != "" {
			t.Errorf("%s: %+v, %v", domain, person, err)
		}
	}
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
	if !strings.Contains(show.String(), "Signing as "+selection.ID+": ") {
		t.Fatalf("the founder was not told what they sign: %q", show.String())
	}
}

// An export that names no person and no certificate is the selected person's,
// of the certificate they hold here for the team: the founder exports their
// admin membership with no terminal, and is told their founder home. A team
// they hold no certificate of, and no selection, are refused with no file.
func TestSelectedFounderExportsTheirMembershipUnnamed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	selection, _ := selectedFounder(t, w)
	p := noKeychain(t, "", "", &bytes.Buffer{})
	certificate, person, err := selectedExport(t.Context(), p, w.domain, "admin", "")
	if err != nil || person == nil || *person != (exportedPerson{ID: selection.ID, Domain: selection.Domain, RegistryURL: selection.Registry, FounderHome: w.home}) {
		t.Fatalf("the selected founder: %+v, %v", person, err)
	}
	path := filepath.Join(canonicalDir(t), "membership.json")
	out, err := executeTeamExportCert(ctx, p, w.domain, "admin", certificate, "", path, w.stack.TXTResolver(), exportWrite)
	if err != nil || out.Status != "exported" || out.CertificateID == "" || out.TeamID != "admin:"+w.domain {
		t.Fatalf("the founder's export: %+v, %v", out, err)
	}
	var missing *refusal
	if _, _, err := selectedExport(t.Context(), p, w.domain, "product", ""); !errors.As(err, &missing) || missing.code != noTeamMembership || !strings.Contains(err.Error(), "holds no certificate for product:"+w.domain) {
		t.Fatalf("a team the founder is not in: %v", err)
	}
	// Their founder home holds no other team's key, and is not named for one.
	for _, other := range []struct{ domain, team string }{{w.domain, "product"}, {w.person.Domain, "admin"}} {
		if _, person, err := selectedExport(t.Context(), p, other.domain, other.team, "c1"); err != nil || person.FounderHome != "" {
			t.Fatalf("%s:%s names the founder home: %+v, %v", other.team, other.domain, person, err)
		}
	}
	t.Setenv("HOME", canonicalDir(t))
	if _, _, err := selectedExport(t.Context(), p, w.domain, "admin", ""); !errors.Is(err, personlocal.ErrNoSelection) {
		t.Fatalf("with no selected person: %v", err)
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

// An own-domain founding binds its admin team to a messaging service from its
// founder home, with the team key it retained and no copy of it: the service
// registration and the team's server record are signed by that key. A person
// whose ID another namespace issued joins, both connect, and the founder
// reads the person's mail, verified as theirs.
func TestFounderHomeBindsItsAdminTeamAndItsPeopleMail(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	founder, teamID, run := w.mailing(t, ctx)
	resolver, base := w.stack.TXTResolver(), w.stack.ServerURL
	invited, err := inviteToTeam(ctx, teamInviteRequest{
		Recipient: w.person.Person.StableID, HumanDomain: w.person.Domain, Team: teamID, Name: "bob",
	}, resolver, founderTeamController(w.home, resolver))
	if err != nil {
		t.Fatalf("invite: %v", err)
	}
	if _, err := executeTeamJoin(ctx, personTerminal(w.person), invited.Invitation, resolver); err != nil {
		t.Fatalf("Bob joins: %v", err)
	}
	if _, err := executePersonConnect(ctx, personTerminal(w.person), base, teamID, resolver); err != nil {
		t.Fatalf("Bob connects: %v", err)
	}
	sent := run("mail", "send", "--to", "founder", "--subject", "Hello", "--body", "From Bob", "--team", teamID,
		"--human", w.person.Person.StableID, "--human-domain", w.person.Domain).answer(t, "conversation_id", "delivered_at", "message_id", "recipient_did", "recipient_stable_id", "status")
	inbox := run("mail", "inbox", "--team", teamID, "--human", founder.ID, "--human-domain", founder.Domain).inbox(t)
	got := message(t, inbox, sent["message_id"].(string))
	if got.FromAlias != "bob" || got.FromStableID != w.person.Person.StableID || got.FromDID != w.person.Person.DIDKey ||
		got.Body != "From Bob" || got.VerificationStatus != awid.Verified {
		t.Fatalf("the founder received %+v, want Bob's verified mail", got)
	}

	// The founder, signed in here and named by no flag, gives no reason to a
	// resolve either: nothing is sent, and the thread stays open. With no
	// reason, they resolve it.
	noHomeSelected(t)
	thread := sent["conversation_id"].(string)
	refused := run("mail", "resolve", thread, "--dropped", "Not needed.", "--team", teamID)
	refused.refused(t, "error")
	if !strings.Contains(string(refused.stdout), droppedByPerson().message) {
		t.Fatalf("a signed-in person's reason: %s", refused.stdout)
	}
	if shown := run("mail", "show", "--conversation-id", thread, "--team", teamID).thread(t); len(shown.Messages) != 1 || shown.Thread.Resolved || shown.Thread.Dropped != nil {
		t.Fatalf("the thread after the refusal: %+v", shown)
	}
	if got := run("mail", "resolve", thread, "--team", teamID).thread(t); !got.Thread.Resolved || got.Thread.Dropped != nil {
		t.Fatalf("the signed-in person's resolve: %+v", got)
	}

	// The same reason on the thread that is resolved now is refused first too:
	// an agent's would send its line there.
	before := len(run("mail", "show", "--conversation-id", thread, "--team", teamID).thread(t).Messages)
	refused = run("mail", "resolve", thread, "--dropped", "Not needed.", "--team", teamID)
	refused.refused(t, "error")
	if !strings.Contains(string(refused.stdout), droppedByPerson().message) {
		t.Fatalf("a signed-in person's reason on a resolved thread: %s", refused.stdout)
	}
	if shown := run("mail", "show", "--conversation-id", thread, "--team", teamID).thread(t); len(shown.Messages) != before || !shown.Thread.Resolved || shown.Thread.Dropped != nil {
		t.Fatalf("the resolved thread after the refusal: %d messages, before %d: %+v", len(shown.Messages), before, shown)
	}
}

// On the machine they founded their domain on, the founder invites a person by
// the ID that who shows them, into their first team, from the terminal; an
// agent there does not get the founding's keys.
func TestAFounderInvitesByID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	founder, _, run := w.mailing(t, ctx)
	noHomeSelected(t)
	var who, said bytes.Buffer
	// The founding registered the founder's address after their ID.
	if exit := runCLI([]string{"who"}, &who, &said); exit != 0 || !strings.Contains(who.String(), "Your address is "+w.domain+"/founder.\nYour ID is "+founder.ID+", at "+w.domain+".") ||
		!strings.Contains(who.String(), "  "+founder.ID+" --human-domain "+w.domain+"\n") {
		t.Fatalf("who the founder is: %d, %s%s", exit, who.String(), said.String())
	}
	if shown := run("who").answer(t, "addresses", "domain", "id"); shown["id"] != founder.ID || shown["domain"] != w.domain ||
		!reflect.DeepEqual(shown["addresses"], []any{w.domain + "/founder"}) {
		t.Fatalf("who the founder is, to a program: %v", shown)
	}

	invite := []string{"team", "invite", w.person.Person.StableID, "--human-domain", w.person.Domain, "--name", "bob"}
	atTerminal := personAt
	personAt = func(p *personSelection) { p.Terminal = func() error { return errors.New("no terminal here") } }
	refused := run(invite...)
	personAt = atTerminal
	if refused.exit == 0 || !strings.Contains(string(refused.stdout), "no terminal here") {
		t.Fatalf("an invitation from no terminal: exit %d, %s", refused.exit, refused.stdout)
	}
	if elsewhere := run(append(invite, "--team", "crew:elsewhere.example")...); elsewhere.exit == 0 {
		t.Fatalf("an invitation into another domain's team: %s", elsewhere.stdout)
	}
	if invited := run(invite...); invited.exit != 0 || !strings.Contains(string(invited.stdout), `"team_id":"main:`+w.domain+`"`) {
		t.Fatalf("the invitation: exit %d, %s %s", invited.exit, invited.stdout, invited.stderr)
	}
}

// mailing binds the founding's admin team to the stack's service from the
// founder home and connects its founder to it through their selected custody.
// run runs a command line as a person: the founder's keychain is never asked.
func (w foundedWorld) mailing(t *testing.T, ctx context.Context) (founder personlocal.Selection, teamID string, run func(args ...string) commandRun) {
	t.Helper()
	resolver := w.stack.TXTResolver()
	founder, _ = selectedFounder(t, w)
	teamID = awid.BuildTeamID(w.domain, "admin")
	base := w.stack.ServerURL
	authority := founderTeamAuthority(w.home, resolver)

	registered, err := registerTeamWithService(ctx, teamID, base, resolver, authority)
	if err != nil || registered.AWIDTeamID != teamID {
		t.Fatalf("register admin:%s with the service from the founder home: %+v, %v", w.domain, registered, err)
	}
	published, err := setTeamServer(ctx, "admin", w.domain, base, resolver, authority)
	if err != nil || published.Status != "published" || published.ServerURL != base {
		t.Fatalf("publish admin's server record from the founder home: %+v, %v", published, err)
	}
	if _, err := os.Stat(standinghome.TeamKeyPath(w.home, w.domain, "admin")); !os.IsNotExist(err) {
		t.Fatalf("the founder home grew a copy of the admin key: %v", err)
	}

	if _, err := executePersonConnect(ctx, noKeychain(t, founder.ID, founder.Domain, &bytes.Buffer{}), base, teamID, resolver); err != nil {
		t.Fatalf("the founder connects through her selected custody: %v", err)
	}

	previousTeam, previousIdentity := teamServiceResolver, identityPinResolver
	teamServiceResolver, identityPinResolver = resolver, resolver
	t.Cleanup(func() { teamServiceResolver, identityPinResolver = previousTeam, previousIdentity })
	previousPerson := personAt
	personAt = func(p *personSelection) {
		p.Terminal = func() error { return nil }
		if p.ID == w.person.Person.StableID {
			p.Keychain = w.person.Keychain
			p.Prompt = func(string) ([]byte, error) { return []byte(personPassphrase), nil }
			return
		}
		p.Prompt = func(string) ([]byte, error) {
			t.Error("the founder's keychain was asked for a passphrase")
			return nil, errors.New("no keychain")
		}
	}
	t.Cleanup(func() { personAt = previousPerson })
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	t.Chdir(canonicalDir(t))
	run = func(args ...string) commandRun {
		var stdout, stderr bytes.Buffer
		exit := runCLI(append(args, "--json"), &stdout, &stderr)
		return commandRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: exit}
	}
	return founder, teamID, run
}

// The signed-in person's events go on over what passes: their sign-in in use
// by another command when a stream ends, and a registry that cannot be
// reached. No passphrase is asked for.
func TestASignedInPersonsEventsOutliveWhatPasses(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	var w foundedWorld
	var backend string
	passes := func(undo func()) { time.AfterFunc(3*time.Second, undo) }
	opens, origin := eventsBefore(t, &backend, "/api", func(open int64, rw http.ResponseWriter, r *http.Request) {
		eventsServe(t, rw, eventsConnected, eventsMail(fmt.Sprintf("m-%d", open), "hello"))
		switch open {
		case 1:
			lock, err := awconfig.TryLockExclusive(filepath.Join(w.home, "founder.lock"))
			for deadline := time.Now().Add(5 * time.Second); err != nil && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
				lock, err = awconfig.TryLockExclusive(filepath.Join(w.home, "founder.lock"))
			}
			if err != nil {
				t.Errorf("the sign-in is held while its stream is open: %v", err)
				return
			}
			passes(func() { _ = lock.Close() })
		case 2:
			networkDown.Store(true)
			passes(func() { networkDown.Store(false) })
		default:
			<-r.Context().Done()
		}
	})
	t.Cleanup(func() { networkDown.Store(false) })
	w = newFoundedWorld(t, ctx, "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+strings.Replace(origin, "127.0.0.1", "localhost", 1))
	backend = strings.TrimSuffix(w.stack.ServerListenerURL, "/api")
	founder, teamID, run := w.mailing(t, ctx)

	out := run("events", "stream", "--timeout", "25", "--team", teamID, "--human", founder.ID, "--human-domain", founder.Domain)
	var mails []any
	for _, event := range eventLines(string(out.stdout)) {
		if event["type"] == string(awid.AgentEventActionableMail) {
			mails = append(mails, event["message_id"])
		}
	}
	if out.exit != 0 || !slices.Equal(mails, []any{"m-1", "m-2", "m-3"}) || opens.Load() != 3 {
		t.Fatalf("exit %d, %d streams, mails %v: %s %s", out.exit, opens.Load(), mails, out.stdout, out.stderr)
	}
}

// --founder-home on the team-service commands is their authority and its
// registry, alone: beside an explicit standing home it is usage, refused
// before anything is read.
func TestTeamServiceFounderHomeIsItsOwnSource(t *testing.T) {
	home := canonicalDir(t)
	for name, args := range map[string][]string{
		"register":   {"id", "team", "register", "--team", "admin:acme.example", "--service", "https://service.example/api"},
		"set-server": {"id", "team", "set-server", "--team", "admin", "--namespace", "acme.example", "--url", "https://service.example/api"},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			argv := append(args, "--founder-home", filepath.Join(home, "founder"), "--identity-home", filepath.Join(home, "standing"), "--json")
			if exit := runCLI(argv, &stdout, &stderr); exit != 2 || !strings.Contains(stdout.String(), "--founder-home") {
				t.Fatalf("exit %d, stdout %s, stderr %s", exit, stdout.String(), stderr.String())
			}
		})
	}
}

// A person the organisation issued is in each of its teams under one name,
// their address's, and their membership carries the address: the invitation
// reads it among their ID's addresses at the team's registry. Before their
// address is registered nothing is signed; another name than their address's
// is refused; with none given, the address's name is theirs.
func TestAnInvitationCarriesThePersonsOrganisationAddress(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	controller, err := orgcreate.LoadProtectedKey(filepath.Join(w.home, "controller.key"))
	if err != nil {
		t.Fatal(err)
	}
	pat := registeredPerson(t, ctx, w.stack, w.pin, w.domain, controller).Person
	teamID := awid.BuildTeamID(w.domain, orgcreate.MainTeam)
	invite := func(name string) (teamInviteOutput, error) {
		return inviteToTeam(ctx, teamInviteRequest{Recipient: pat.StableID, HumanDomain: w.domain, Team: teamID, Name: name},
			resolver, founderTeamController(w.home, resolver))
	}
	refusedAs := func(err error, code string) bool {
		var refused *refusal
		return errors.As(err, &refused) && refused.code == code
	}
	if _, err := invite("pat"); !refusedAs(err, "person_address_required") {
		t.Fatalf("an invitation before the person's address: %v", err)
	}
	registry, err := registrysel.Client(resolver, w.pin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RegisterAddressAt(ctx, w.pin, w.domain, "pat", pat.StableID, pat.DIDKey, controller); err != nil {
		t.Fatalf("register the person's address: %v", err)
	}
	if _, err := invite("patricia"); !refusedAs(err, "member_name_mismatch") {
		t.Fatalf("an invitation under another name than the address's: %v", err)
	}
	invited, err := invite("")
	if err != nil || invited.Alias != "pat" {
		t.Fatalf("the invitation: %+v, %v", invited, err)
	}
	teamKey, err := standinghome.LoadTeamKey(w.home, w.domain, orgcreate.MainTeam)
	if err != nil {
		t.Fatal(err)
	}
	members, err := registry.ListCertificates(ctx, w.pin, w.domain, orgcreate.MainTeam, true, teamKey)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, member := range members {
		if member.CertificateID == invited.CertificateID {
			found = member.MemberAddress == w.domain+"/pat" && member.Alias == "pat" && member.MemberDIDAW == pat.StableID
		}
	}
	if !found {
		t.Fatalf("the registered membership does not carry the address: %+v", members)
	}
}
