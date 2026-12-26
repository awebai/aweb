package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// outsidePersonWorld is a real two-registry stack: the team's namespace and
// its team crew at the server's own registry, and a self-held person issued
// by another namespace, which a second registry serves. The person's ID, key
// and issuer are that other namespace's. certificateID is set once the team
// key's home has added the person to crew.
type outsidePersonWorld struct {
	op            serviceOperator
	person        personWorld
	certificateID string
}

// newOutsidePerson is the world before the person is in any team.
func newOutsidePerson(t *testing.T, ctx context.Context) outsidePersonWorld {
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
	return outsidePersonWorld{op: op, person: person}
}

// newOutsidePersonWorld is the world with the person added to crew.
func newOutsidePersonWorld(t *testing.T, ctx context.Context) outsidePersonWorld {
	t.Helper()
	w := newOutsidePerson(t, ctx)
	added, err := executeTeamAddMember(ctx, resolvedHome(t, w.op.home), teamAddMemberRequest{
		Team: "crew", Namespace: w.op.domain, DID: w.person.Person.DIDKey, DIDAW: w.person.Person.StableID, Name: "bob", Global: true, Registry: w.op.pin(t),
	}, w.op.stack.TXTResolver())
	if err != nil {
		t.Fatalf("add the outside person to the team: %v", err)
	}
	w.certificateID = added.CertificateID
	return w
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

// personTerminal is p as --human selects them, at a terminal.
func personTerminal(p personWorld) *personSelection {
	return &personSelection{
		ID: p.Person.StableID, Domain: p.Domain, Keychain: p.Keychain,
		Prompt:   func(string) ([]byte, error) { return []byte(personPassphrase), nil },
		Terminal: func() error { return nil },
		Show:     &bytes.Buffer{},
	}
}

// Alice's home, holding crew's key, invites a person by the ID another
// namespace issued them: the person's current key and chain are read at
// their own issuer's registry, never from the invitation's operands, and
// crew's certificate for exactly that ID and key is registered at crew's
// registry. The person joins with the invitation as themselves: the
// certificate is read at crew's registry, installed into their record, and
// read back active. Their ID, key, issuer and registry are unchanged, and a
// second join changes nothing.
func TestPersonInvitedByTheirIDJoinsTheTeam(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newOutsidePerson(t, ctx)
	resolver := w.op.stack.TXTResolver()
	bob := w.person.Person
	before := *bob

	invited, err := executeTeamInvite(ctx, resolvedHome(t, w.op.home), teamInviteRequest{
		Recipient: bob.StableID, HumanDomain: w.person.Domain, Team: w.op.teamID, Name: "bob", Registry: w.op.pin(t),
	}, resolver)
	if err != nil {
		t.Fatalf("invite: %v", err)
	}
	if invited.Status != "invited" || invited.TeamID != w.op.teamID || invited.Alias != "bob" || invited.MemberDIDAW != bob.StableID ||
		invited.MemberDIDKey != bob.DIDKey || invited.MemberDomain != w.person.Domain || invited.CertificateID == "" || invited.Invitation == "" {
		t.Fatalf("invite answered %+v", invited)
	}

	joined, err := executeTeamJoin(ctx, personTerminal(w.person), invited.Invitation, resolver)
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	want := teamJoinOutput{
		Status: "joined", TeamID: w.op.teamID, Alias: "bob", CertificateID: invited.CertificateID,
		MemberDIDAW: bob.StableID, MemberDIDKey: bob.DIDKey, MemberDomain: w.person.Domain, Membership: "active",
	}
	if joined != want {
		t.Fatalf("join answered %+v, want %+v", joined, want)
	}
	dir, err := awconfig.HumanRecordDir(w.person.Domain, bob.StableID)
	if err != nil {
		t.Fatal(err)
	}
	state, err := awconfig.LoadTeamStateFromIdentityHome(dir)
	if err != nil {
		t.Fatal(err)
	}
	if membership := state.Membership(w.op.teamID); membership == nil || membership.RegistryURL != w.op.pin(t) || len(state.Memberships) != 1 {
		t.Fatalf("recorded memberships %+v", state.Memberships)
	}
	after, err := awconfig.LoadHumanRecord(w.person.Domain, bob.StableID)
	if err != nil {
		t.Fatal(err)
	}
	if after.StableID != before.StableID || after.DIDKey != before.DIDKey || after.Domain != before.Domain || after.RegistryURL != before.RegistryURL {
		t.Fatalf("the person changed: %+v, was %+v", after, before)
	}

	held := treeOf(t, dir)
	again, err := executeTeamJoin(ctx, personTerminal(w.person), invited.Invitation, resolver)
	want.Status = "already_joined"
	if err != nil || again != want {
		t.Fatalf("joining again: %+v, %v", again, err)
	}
	if !reflect.DeepEqual(treeOf(t, dir), held) {
		t.Fatal("joining again changed the person's record")
	}
}

// An invitation names a registered person of the named domain: an ID that
// domain has not registered, and an email address, are refused before any
// certificate is signed, and crew's members are unchanged.
func TestTeamInviteRefusesWhatIsNotAPersonsID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newOutsidePerson(t, ctx)
	resolver := w.op.stack.TXTResolver()
	home := resolvedHome(t, w.op.home)
	members := func() teamMembersOutput {
		t.Helper()
		out, err := executeTeamMembers(ctx, home, w.op.teamID, w.op.pin(t), true, resolver)
		if err != nil {
			t.Fatalf("members: %v", err)
		}
		return out
	}
	held, tree := members(), treeOf(t, w.op.home)

	unregistered := awid.ComputeStableID(newKey(t).Public().(ed25519.PublicKey))
	_, err := executeTeamInvite(ctx, home, teamInviteRequest{Recipient: unregistered, HumanDomain: w.person.Domain, Team: w.op.teamID, Name: "nobody", Registry: w.op.pin(t)}, resolver)
	if err == nil || !strings.Contains(err.Error(), "resolve "+unregistered) {
		t.Fatalf("an ID the domain has not registered: %v", err)
	}
	agent := registeredAgentID(t, ctx, w)
	_, err = executeTeamInvite(ctx, home, teamInviteRequest{Recipient: agent, HumanDomain: w.person.Domain, Team: w.op.teamID, Name: "agent", Registry: w.op.pin(t)}, resolver)
	var refused *refusal
	if !errors.As(err, &refused) || refused.code != "not_a_person" {
		t.Fatalf("an agent's ID: %v, want not_a_person", err)
	}
	_, err = executeTeamInvite(ctx, home, teamInviteRequest{Recipient: "bob@example.com", Team: w.op.teamID, Registry: w.op.pin(t)}, resolver)
	if !errors.As(err, &refused) || refused.code != "email_invitation_unavailable" {
		t.Fatalf("an email address: %v, want email_invitation_unavailable", err)
	}
	if !reflect.DeepEqual(members(), held) || !reflect.DeepEqual(treeOf(t, w.op.home), tree) {
		t.Fatal("a refused invitation changed the team or the inviting home")
	}
}

// An invitation is for the person it names: another person of the same
// domain joining with it is refused, and their record is not written.
func TestTeamJoinRefusesAnotherPersonsInvitation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newOutsidePerson(t, ctx)
	resolver := w.op.stack.TXTResolver()
	invited, err := executeTeamInvite(ctx, resolvedHome(t, w.op.home), teamInviteRequest{
		Recipient: w.person.Person.StableID, HumanDomain: w.person.Domain, Team: w.op.teamID, Name: "bob", Registry: w.op.pin(t),
	}, resolver)
	if err != nil {
		t.Fatalf("invite: %v", err)
	}
	carol := registeredPerson(t, ctx, w.op.stack, w.op.stack.TeamRegistryURL, w.person.Domain, w.person.NamespaceKey)
	dir, err := awconfig.HumanRecordDir(carol.Domain, carol.Person.StableID)
	if err != nil {
		t.Fatal(err)
	}
	held := treeOf(t, dir)
	_, err = executeTeamJoin(ctx, personTerminal(carol), invited.Invitation, resolver)
	var refused *refusal
	if !errors.As(err, &refused) || refused.code != "member_mismatch" {
		t.Fatalf("another person joined: %v, want member_mismatch", err)
	}
	if !reflect.DeepEqual(treeOf(t, dir), held) {
		t.Fatal("a refused join wrote the other person's record")
	}
}

// registeredAgentID is an agent's did:aw that the person's namespace issued
// and registered at the second registry.
func registeredAgentID(t *testing.T, ctx context.Context, w outsidePersonWorld) string {
	t.Helper()
	registryURL := w.op.stack.TeamRegistryURL
	registry := awid.NewAWIDRegistryClient(w.op.stack.RegistryHTTPClient(t), w.op.stack.TXTResolver())
	if err := registry.Resolver.TrustRegistryOrigin(registryURL); err != nil {
		t.Fatal(err)
	}
	key := newKey(t)
	id, didKey := awid.ComputeStableID(key.Public().(ed25519.PublicKey)), didOf(key)
	if err := registry.RegisterIdentitySigned(ctx, registryURL, didKey, id, awid.KeySigner(key)); err != nil {
		t.Fatalf("register the agent's did:aw: %v", err)
	}
	evidence := awid.NewIDStatusClient(registry, w.op.stack.TXTResolver())
	evidence.Route = func(context.Context, string) (string, error) { return registryURL, nil }
	bundle, err := awid.IssueIDChild(awconfig.IDIssuanceFileStore{Dir: filepath.Join(t.TempDir(), "agent-issuance")}, awid.IDChild{
		ID: id, Domain: w.person.Domain, Parent: map[string]any{"kind": "namespace", "id": w.person.Domain}, Kind: "agent",
	}, nil, evidence.IDChainEvidence(ctx, nil, awid.IDChainSubject{ID: id, DIDKey: didKey}, w.person.Domain), awid.KeySigner(w.person.NamespaceKey), time.Now())
	if err != nil {
		t.Fatalf("the root issues the agent: %v", err)
	}
	if _, err := registry.RegisterIDCertificateAt(ctx, registryURL, bundle, awid.KeySigner(key), nil, nil); err != nil {
		t.Fatalf("register the agent's certificate: %v", err)
	}
	return id
}

// The command line: `aweb team invite` from the team key's home answers the
// invitation in JSON, and an email address is refused with exit 2 and its
// code, before anything is read or signed.
func TestTeamInviteCommandLine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newOutsidePerson(t, ctx)
	run := w.op.run(t, w.op.home, "team", "invite", w.person.Person.StableID, "--human-domain", w.person.Domain, "--team", w.op.teamID, "--name", "bob", "--registry", w.op.pin(t))
	var invited teamInviteOutput
	if run.exit != 0 || json.Unmarshal(run.stdout, &invited) != nil || invited.Status != "invited" || invited.MemberDIDKey != w.person.Person.DIDKey {
		t.Fatalf("exit %d, stdout %s, stderr %s", run.exit, run.stdout, run.stderr)
	}
	decoded, err := decodeTeamInvitation(invited.Invitation)
	if err != nil || decoded.RegistryURL != w.op.pin(t) || decoded.CertificateID != invited.CertificateID || decoded.MemberDIDAW != w.person.Person.StableID {
		t.Fatalf("the invitation decodes as %+v, %v", decoded, err)
	}

	refused := w.op.run(t, w.op.home, "team", "invite", "bob@example.com", "--team", w.op.teamID)
	if refused.exit != 2 || !strings.Contains(string(refused.stdout), "email_invitation_unavailable") {
		t.Fatalf("an email: exit %d, stdout %s, stderr %s", refused.exit, refused.stdout, refused.stderr)
	}
}

// A person whose ID another namespace issued, at another registry, uses the
// team they joined: connect carries their ID statement, which their own
// registry signs for their key, and their mail carries the team statement
// first and that ID statement second. The service delivers the mail as the
// person's, under the person's own ID and key, with their active membership
// of the team.
//
// The recipient verifies the mail at the registry the person's presented ID
// chain selects: its domain's own _awid record names the second registry,
// whose status evidence verifies the chain for this person and key, and whose
// key log has the signing key current (docs/identity-messaging-contract.md,
// "Received global senders without an address"; aweb-adyx.43.2). Before, it
// read verification_stale, and a stale row stops a selected person's mail
// sync for good (mail_changes.go), as the own-servers manual case showed.
func TestOutsidePersonConnectsAndMailsTheirTeam(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newOutsidePersonTeamWorld(t, ctx).connected(t, ctx)
	previous := identityPinResolver
	identityPinResolver = w.op.stack.TXTResolver()
	t.Cleanup(func() { identityPinResolver = previous })
	prompts := 0
	w.asPerson(t, &prompts)
	t.Chdir(canonicalDir(t))

	run := w.personRun(t, &prompts, "mail", "send", "--to", "seat", "--subject", "Hello", "--body", "From another issuer")
	sent := run.answer(t, "conversation_id", "delivered_at", "message_id", "recipient_did", "status")
	received := message(t, w.agentProcessRun(t, ctx, "mail", "inbox").inbox(t), sent["message_id"].(string))
	if received.FromAlias != "person" || received.FromStableID != w.person.Person.StableID || received.FromDID != w.person.Person.DIDKey ||
		received.Body != "From another issuer" || received.SenderMembership == nil {
		t.Fatalf("the agent received %+v, want the outside person's mail", received)
	}
	if m := *received.SenderMembership; m.TeamID != w.op.teamID || m.MemberDIDAW != w.person.Person.StableID || m.State != "active" {
		t.Fatalf("the service attests the sender as %+v", m)
	}
	if received.VerificationStatus != awid.Verified {
		t.Fatalf("the recipient verified the outside person's mail as %q, want %q", received.VerificationStatus, awid.Verified)
	}
}

// agentProcessRun runs the command line as the world's agent in a client
// process of its own, as installed: its DNS is the fixture's zone, it trusts
// the fixture's CA, and it reaches a registry learned from DNS through its
// pinned transport, which isolated development allows on loopback.
func (w personTeamWorld) agentProcessRun(t *testing.T, ctx context.Context, args ...string) commandRun {
	t.Helper()
	client, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	env := []string{clientZoneEnv + "=" + w.op.stack.zoneAddress(), "SSL_CERT_FILE=" + w.op.stack.RegistryCAFile,
		"APP_ENV=development", "AWEB_FEDERATION_TEST=1"}
	run := runAweb(t, ctx, client, canonicalDir(t), "http://127.0.0.1:9", env, append(append([]string{"--identity-home", w.agent}, args...), "--json")...)
	return commandRun{stdout: run.stdout, stderr: run.stderr, exit: run.exit}
}

// invitedOutsidePerson is the outside person's world with crew's invitation
// to them.
func invitedOutsidePerson(t *testing.T, ctx context.Context) (outsidePersonWorld, teamInviteOutput) {
	t.Helper()
	w := newOutsidePerson(t, ctx)
	invited, err := executeTeamInvite(ctx, resolvedHome(t, w.op.home), teamInviteRequest{
		Recipient: w.person.Person.StableID, HumanDomain: w.person.Domain, Team: w.op.teamID, Name: "bob", Registry: w.op.pin(t),
	}, w.op.stack.TXTResolver())
	if err != nil {
		t.Fatalf("invite: %v", err)
	}
	return w, invited
}

// Join reports active membership only for the certificate it installed,
// current under the team's current key: when the team key rotates after the
// invitation, the old-key certificate is not active membership although the
// registry still answers its status active, and join refuses
// team_key_not_current and writes nothing.
func TestTeamJoinIsNotActiveAfterTheTeamKeyRotates(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w, invited := invitedOutsidePerson(t, ctx)
	registry := awid.NewAWIDRegistryClient(w.op.stack.RegistryHTTPClient(t), w.op.stack.TXTResolver())
	if err := registry.Resolver.TrustRegistryOrigin(w.op.pin(t)); err != nil {
		t.Fatal(err)
	}
	teamKey, err := standinghome.LoadTeamKey(w.op.home, w.op.domain, "crew")
	if err != nil {
		t.Fatalf("crew's key: %v", err)
	}
	rotateTeamKeyAtRegistry(t, w.op.stack, w.op.pin(t), w.op.domain, "crew", didOf(teamKey), didOf(newKey(t)), w.op.controller)
	status, err := registry.GetTeamCertificateStatus(ctx, w.op.pin(t), w.op.domain, "crew", invited.CertificateID)
	if err != nil || status.Status != "active" {
		t.Fatalf("the old-key certificate's status after rotation: %+v, %v; the control needs it to still answer active", status, err)
	}
	dir, err := awconfig.HumanRecordDir(w.person.Domain, w.person.Person.StableID)
	if err != nil {
		t.Fatal(err)
	}
	held := treeOf(t, dir)

	out, err := executeTeamJoin(ctx, personTerminal(w.person), invited.Invitation, w.op.stack.TXTResolver())
	var refused *refusal
	if !errors.As(err, &refused) || refused.code != "team_key_not_current" {
		t.Fatalf("join after rotation: %+v, %v; want team_key_not_current", out, err)
	}
	if !reflect.DeepEqual(treeOf(t, dir), held) {
		t.Fatal("a refused join wrote the person's record")
	}
}

// A revoked certificate is not joined: join refuses it, and the person's
// record is not written.
func TestTeamJoinRefusesARevokedCertificate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w, invited := invitedOutsidePerson(t, ctx)
	if _, err := executeTeamRemoveMember(ctx, resolvedHome(t, w.op.home), teamRemoveMemberRequest{
		Team: "crew", Namespace: w.op.domain, CertificateID: invited.CertificateID, Registry: w.op.pin(t),
	}, w.op.stack.TXTResolver()); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	dir, err := awconfig.HumanRecordDir(w.person.Domain, w.person.Person.StableID)
	if err != nil {
		t.Fatal(err)
	}
	held := treeOf(t, dir)
	out, err := executeTeamJoin(ctx, personTerminal(w.person), invited.Invitation, w.op.stack.TXTResolver())
	var refused *refusal
	if !errors.As(err, &refused) || refused.code != "membership_not_active" {
		t.Fatalf("join of a revoked certificate: %+v, %v; want membership_not_active", out, err)
	}
	if !reflect.DeepEqual(treeOf(t, dir), held) {
		t.Fatal("a refused join wrote the person's record")
	}
}

// At the person-facing path, an invitation whose registry the team's
// namespace record contradicts is refused before the person signs anything:
// the team here is in the person's own namespace, whose record names the
// second registry, and the invitation names the first.
func TestTeamJoinRefusesARegistryTheTeamsRecordContradicts(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w, invited := invitedOutsidePerson(t, ctx)
	decoded, err := decodeTeamInvitation(invited.Invitation)
	if err != nil {
		t.Fatal(err)
	}
	decoded.TeamID = awid.BuildTeamID(w.person.Domain, "crew")
	crossed, err := encodeTeamInvitation(decoded)
	if err != nil {
		t.Fatal(err)
	}
	person := personTerminal(w.person)
	show := &bytes.Buffer{}
	person.Show = show
	if _, err := executeTeamJoin(ctx, person, crossed, w.op.stack.TXTResolver()); err == nil || !strings.Contains(err.Error(), w.op.pin(t)) {
		t.Fatalf("a crossed registry: %v", err)
	}
	if show.Len() != 0 {
		t.Fatalf("the person was asked to sign before the refusal: %q", show.String())
	}
}

// rotateTeamKeyAtRegistry rotates domain/name's team key at registryURL from
// expected to next, signed by the namespace controller, through the Python
// awid client, whose request the registry's rotate route accepts. (The Go
// client's RotateTeamKey sends no expected_team_did_key, which the route now
// requires; that is reported, not changed here.)
func rotateTeamKeyAtRegistry(t *testing.T, stack realStack, registryURL, domain, name, expected, next string, controller ed25519.PrivateKey) {
	t.Helper()
	// By this file, since a test may have left the package's directory.
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	project := filepath.Join(filepath.Dir(file), "../../../../../awid")
	const script = `
import asyncio, sys
from awid.registry import RegistryClient
url, domain, name, expected, nxt, seed = sys.argv[1:7]
async def main():
    client = RegistryClient(registry_url=url)
    await client.rotate_team_key(domain, name, expected_team_did_key=expected, new_team_did_key=nxt, namespace_controller_signing_key=bytes.fromhex(seed))
asyncio.run(main())
`
	command := exec.Command("uv", "run", "--offline", "--frozen", "--project", project, "python", "-c", script,
		registryURL, domain, name, expected, next, hex.EncodeToString(controller.Seed()))
	command.Env = append(os.Environ(), "SSL_CERT_FILE="+stack.RegistryCAFile)
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("rotate %s/%s's key: %v: %s", domain, name, err, out)
	}
}

// Join's success names the person it checked: when the person's record
// changes to another key after the certificate is installed, with the
// team's certificate still current, join refuses the changed selection
// rather than report the new key as joined.
func TestTeamJoinRefusesAPersonChangedBeforeItsFinalRead(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w, invited := invitedOutsidePerson(t, ctx)
	afterTeamJoinInstall = func() {
		changed := *w.person.Person
		changed.DIDKey = didOf(newKey(t))
		if err := awconfig.SaveHumanRecord(&changed); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { afterTeamJoinInstall = nil })

	out, err := executeTeamJoin(ctx, personTerminal(w.person), invited.Invitation, w.op.stack.TXTResolver())
	if err == nil || !strings.Contains(err.Error(), "changed after it was selected") {
		t.Fatalf("join with a changed person: %+v, %v; want the changed selection refused", out, err)
	}
}

// An email recipient is refused before any home is selected or read: with no
// standing home at all, the command line answers email_invitation_unavailable,
// exit 2, as its JSON error.
func TestTeamInviteRefusesAnEmailBeforeSelectingAHome(t *testing.T) {
	home := filepath.Join(canonicalDir(t), "absent")
	var stdout, stderr bytes.Buffer
	exit := runCLI([]string{"--identity-home", home, "team", "invite", "bob@example.com", "--team", "crew:example.com", "--json"}, &stdout, &stderr)
	if exit != 2 || !strings.Contains(stdout.String(), `"code":"email_invitation_unavailable"`) {
		t.Fatalf("exit %d, stdout %s, stderr %s", exit, stdout.String(), stderr.String())
	}
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Fatalf("the refused invite made the home: %v", err)
	}
}

// A service that has never met the person's registry refuses their first
// connect while it starts following it; connect waits and is admitted.
func TestOutsidePersonConnectsToAServiceThatHasNotMetTheirRegistry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	newPersonTeamWorldWith(t, ctx, true, "AW_COMMAND_UNMET_TEAM_REGISTRY=true").connected(t, ctx)
}
