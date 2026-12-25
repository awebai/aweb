package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standingregistry"
)

// siteOrganization is what the service lists for an organization the held
// person made on the site: one label under the domain the service issues
// under, with its admin team and its first team.
func siteOrganization(h *heldPersonService, slug string) map[string]any {
	domain := slug + "." + h.person.Domain
	return map[string]any{"domain": domain, "registry_origin": h.person.Person.RegistryURL, "person_id": h.person.Person.StableID,
		"custody": "service", "admin_team_id": "admin:" + domain, "teams": []any{"admin:" + domain, "main:" + domain}}
}

// A person who made their organization on the site signs in on their
// computer: aweb status names that organization, and does not tell them to
// make one. Found by a real walk of a site-made person on aweb 0.1.8, where
// status said "Organizations: none yet" and gave `aweb org create NAME` as
// the next step (person-model build plan, C5).
func TestStatusNamesAnOrganizationMadeOnTheSite(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	previous := teamServiceResolver
	teamServiceResolver = w.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previous })
	h := &heldPersonService{t: t, person: w.person, resolver: teamServiceResolver}
	signInHeld(t, ctx, h)
	h.organizations = []map[string]any{siteOrganization(h, "acme")}
	t.Chdir(canonicalDir(t))
	status := func(args ...string) string {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if exit := runCLI(append([]string{"status"}, args...), &stdout, &stderr); exit != 0 || stderr.Len() != 0 {
			t.Fatalf("aweb status: exit %d\n%s%s", exit, stdout.String(), stderr.String())
		}
		return stdout.String()
	}
	made := "acme." + w.person.Domain

	said := status()
	if !strings.Contains(said, "Organizations: "+made+".\nIf acme has no directory on this computer yet, make an empty one and run in it: aweb org create acme\n") || strings.Contains(said, "aweb org create NAME") {
		t.Fatalf("aweb status of a person with an organization made on the site:\n%s", said)
	}
	var answer struct {
		Organizations []string `json:"organizations"`
		Unread        string   `json:"organizations_unread"`
		Next          string   `json:"next"`
	}
	if err := json.Unmarshal([]byte(status("--json")), &answer); err != nil || !slices.Contains(answer.Organizations, made) || answer.Unread != "" || answer.Next == "aweb org create NAME" {
		t.Fatalf("aweb status --json: %+v, %v", answer, err)
	}

	// A list that names a team of another organization is not one the
	// service can mean: nothing of it is shown, and status says it could
	// not read them.
	wrong := siteOrganization(h, "acme")
	wrong["teams"] = []any{"main:elsewhere.example"}
	h.organizations = []map[string]any{wrong}
	if said := status(); strings.Contains(said, made) || !strings.Contains(said, "Those you have at aweb could not be read: ") {
		t.Fatalf("aweb status with a list that cannot be meant:\n%s", said)
	}

	// The service not answering is said, and is not "none yet".
	h.organizations, h.organizationsDown = nil, true
	said = status()
	if !strings.Contains(said, "Those you have at aweb could not be read: ") || strings.Contains(said, "none yet") {
		t.Fatalf("aweb status with the service not answering:\n%s", said)
	}
}

// siteMember is the person an organization is made on the site for: their
// ID and current key, the domain and registry the service issues under, and
// the key of that domain's namespace.
type siteMember struct {
	id, key, issuer, pin string
	namespaceKey         ed25519.PrivateKey
	resolver             awid.TXTResolver
}

// heldMember is the person whose key h's service holds.
func heldMember(h *heldPersonService) siteMember {
	return siteMember{id: h.person.Person.StableID, key: h.person.Person.DIDKey, issuer: h.person.Domain,
		pin: h.person.Person.RegistryURL, namespaceKey: h.person.NamespaceKey, resolver: h.resolver}
}

// madeOnSite is an organization the service made for a person at the real
// registry, as the site does: a namespace one label under the domain the
// service issues under, whose controller authorises its own, with its
// admin team and its first team, each under a key the service keeps, and
// the person's certificate of each, registered.
type madeOnSite struct {
	domain       string
	member       siteMember
	registry     *awid.RegistryClient
	pin          string
	controller   ed25519.PrivateKey
	keys         map[string]ed25519.PrivateKey
	certificates map[string]string
}

func makeOnSite(t *testing.T, ctx context.Context, w foundedWorld, member siteMember, slug string) madeOnSite {
	t.Helper()
	m := madeOnSite{domain: slug + "." + member.issuer, member: member, pin: member.pin, keys: map[string]ed25519.PrivateKey{}, certificates: map[string]string{}}
	m.registry = awid.NewAWIDRegistryClient(w.stack.RegistryHTTPClient(t), member.resolver)
	if err := m.registry.Resolver.TrustRegistryOrigin(m.pin); err != nil {
		t.Fatal(err)
	}
	controller := newKey(t)
	m.controller = controller
	registerHostedNamespace(t, w.stack, m.pin, m.domain, controller, member.namespaceKey)
	for _, team := range []string{"admin", orgcreate.MainTeam} {
		m.keys[team] = newKey(t)
		if _, err := standingregistry.CreateTeam(ctx, member.resolver, m.pin, m.domain, team, "", didOf(m.keys[team]), controller); err != nil {
			t.Fatalf("the service creates %s:%s: %v", team, m.domain, err)
		}
		certificate := m.certify(t, team, m.keys[team])
		if err := m.registry.RegisterCertificate(ctx, m.pin, m.domain, team, certificate, m.keys[team]); err != nil {
			t.Fatalf("the service registers the person's certificate of %s: %v", team, err)
		}
		m.certificates[awid.BuildTeamID(m.domain, team)] = encodedCertificate(t, certificate)
	}
	return m
}

// makeOnSiteHeld is makeOnSite for the person whose key h's service holds,
// which then lists the organization and hands over their certificates.
func makeOnSiteHeld(t *testing.T, ctx context.Context, w foundedWorld, h *heldPersonService, slug string) madeOnSite {
	t.Helper()
	m := makeOnSite(t, ctx, w, heldMember(h), slug)
	h.memberships = m.certificates
	h.organizations = []map[string]any{siteOrganization(h, slug)}
	return m
}

// certify signs the person's certificate of team with key.
func (m madeOnSite) certify(t *testing.T, team string, key ed25519.PrivateKey) *awid.TeamCertificate {
	t.Helper()
	certificate, err := awid.SignTeamCertificate(key, awid.TeamCertificateFields{
		Team: awid.BuildTeamID(m.domain, team), MemberDIDKey: m.member.key, MemberDIDAW: m.member.id,
		Alias: "bea", IdentityScope: "global",
	})
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

func encodedCertificate(t *testing.T, certificate *awid.TeamCertificate) string {
	t.Helper()
	encoded, err := awid.EncodeTeamCertificateHeader(certificate)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// A person who made their organization on the site gives it a directory on
// their computer with the command status names, `aweb org create NAME`: the
// organization, its teams and their own current certificate of each are
// read at its registry, and the directory gets the aweb-org.yaml a creation
// writes, so `aweb spawn` works there. What the service says is checked,
// never taken: a certificate that is not theirs, or one the registry does
// not hold, writes nothing. A directory that already holds other settings
// keeps them (person-model build plan, C5).
func TestOrgCreateGivesAnOrganizationMadeOnTheSiteItsDirectory(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	previous := teamServiceResolver
	teamServiceResolver = w.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previous })
	h := &heldPersonService{t: t, person: w.person, resolver: teamServiceResolver}
	signInHeld(t, ctx, h)
	m := makeOnSiteHeld(t, ctx, w, h, "acme")
	main, admin := awid.BuildTeamID(m.domain, orgcreate.MainTeam), awid.BuildTeamID(m.domain, "admin")
	create := func(directory string) (int, string) {
		t.Helper()
		t.Chdir(directory)
		var stdout, stderr bytes.Buffer
		exit := runCLI([]string{"org", "create", "acme"}, &stdout, &stderr)
		return exit, stdout.String() + stderr.String()
	}
	settings := func(directory string) string {
		t.Helper()
		held, err := os.ReadFile(filepath.Join(directory, "aweb-org.yaml"))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return string(held)
	}

	// The service hands over the admin certificate as the first team's.
	theirs := h.memberships[main]
	h.memberships[main] = h.memberships[admin]
	refused := canonicalDir(t)
	if exit, said := create(refused); exit == 0 || !strings.Contains(said, "is not your certificate of "+main) || settings(refused) != "" {
		t.Fatalf("a certificate of another team: exit %d, settings %q\n%s", exit, settings(refused), said)
	}
	// It hands over one the registry does not hold, under a key that is
	// not the team's.
	h.memberships[main] = encodedCertificate(t, m.certify(t, orgcreate.MainTeam, newKey(t)))
	if exit, said := create(refused); exit == 0 || settings(refused) != "" {
		t.Fatalf("a certificate the registry does not hold: exit %d, settings %q\n%s", exit, settings(refused), said)
	}
	h.memberships[main] = theirs

	// A directory with other settings keeps them.
	other := canonicalDir(t)
	if err := os.WriteFile(filepath.Join(other, "aweb-org.yaml"), []byte("organization: other\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if exit, said := create(other); exit == 0 || settings(other) != "organization: other\n" {
		t.Fatalf("a directory with other settings: exit %d, settings %q\n%s", exit, settings(other), said)
	}

	directory := canonicalDir(t)
	exit, said := create(directory)
	want := "acme is ready, at " + m.domain + ". Its settings are in aweb-org.yaml, in this directory.\n" +
		"\nNext, so your agents can run on this computer:\n\n  aweb machine add\n" +
		"\nThen start your first one:\n\n  aweb spawn " + orgcreate.FirstSoul + "\n"
	if exit != 0 || said != want {
		t.Fatalf("aweb org create acme: exit %d\n%s\nwant\n%s", exit, said, want)
	}
	if got := settings(directory); got != string(orgcreate.Definition("acme", m.domain, true)) {
		t.Fatalf("the directory's settings:\n%s", got)
	}
	// The same command again changes nothing and says the same.
	if exit, again := create(directory); exit != 0 || again != want {
		t.Fatalf("aweb org create acme again: exit %d\n%s", exit, again)
	}
	// Asked for a machine answer, it is one object naming the organization.
	var stdout, stderr bytes.Buffer
	var answer struct {
		Status string `json:"status"`
		Domain string `json:"domain"`
		Name   string `json:"name"`
	}
	if exit := runCLI([]string{"org", "create", "acme", "--json"}, &stdout, &stderr); exit != 0 || stderr.Len() != 0 ||
		json.Unmarshal(stdout.Bytes(), &answer) != nil || answer.Status != "created" || answer.Domain != m.domain || answer.Name != "acme" {
		t.Fatalf("aweb org create acme --json: exit %d\n%s%s", exit, stdout.String(), stderr.String())
	}
}

// A person whose key their service holds starts an agent in a team of an
// organization made on the site. What `aweb spawn` reads and does as the
// person, a member of that team, it does through their signed-in session,
// with no key or record of theirs on the computer: their certificate of
// the team, proved current at the registry; the names taken in the team;
// the team's service, read at the registry with nobody's signature; and
// the invitation of the agent their machine issued, minted by the service
// as them (person-model build plan, C5).
func TestAHeldPersonStartsAnAgentThroughTheirService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	h := &heldPersonService{t: t, person: w.person, resolver: resolver}
	selection := signInHeld(t, ctx, h)
	m := makeOnSiteHeld(t, ctx, w, h, "acme")
	mainID := awid.BuildTeamID(m.domain, orgcreate.MainTeam)
	person := func() *personSelection { return noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{}) }
	coded := func(err error) string {
		var coded *codedError
		if errors.As(err, &coded) {
			return coded.code
		}
		var refused *refusal
		if errors.As(err, &refused) {
			return refused.code
		}
		return ""
	}
	kept := canonicalDir(t)

	// Their certificate of the team, as a start that names nobody asks.
	certificateID, named, err := selectedExport(ctx, noKeychain(t, "", "", &bytes.Buffer{}), m.domain, orgcreate.MainTeam, "")
	if err != nil || certificateID != "" || named == nil || named.ID != selection.ID || !named.HostedTeam {
		t.Fatalf("the person a start reads as: %q, %+v, %v", certificateID, named, err)
	}
	membership := filepath.Join(kept, "membership.json")
	exported, err := executeTeamExportCert(ctx, noKeychain(t, named.ID, named.Domain, &bytes.Buffer{}), m.domain, orgcreate.MainTeam, "", "", membership, resolver, exportWrite)
	if err != nil || exported.Status != "exported" || exported.TeamID != mainID {
		t.Fatalf("export the held person's membership: %+v, %v", exported, err)
	}
	raw, err := os.ReadFile(membership)
	if err != nil {
		t.Fatal(err)
	}
	handback, err := parseMembershipHandback(raw)
	if err != nil || handback.Certificate != h.memberships[mainID] || handback.CertificateID != exported.CertificateID {
		t.Fatalf("the exported membership: %+v, %v", handback, err)
	}
	// It proves what a start holds it to: the person's current membership
	// of the team at the team's registry.
	if _, err := m.registry.CheckMembershipHandback(ctx, handback, awid.ExpectedMembership{RegistryURL: m.pin, TeamID: mainID, PersonDIDAW: selection.ID, PersonDIDKey: h.person.Person.DIDKey}); err != nil {
		t.Fatalf("the exported membership proves no membership: %v", err)
	}
	// A team of the organization they are not in.
	if _, err := standingregistry.CreateTeam(ctx, resolver, m.pin, m.domain, "product", "", didOf(newKey(t)), m.controller); err != nil {
		t.Fatal(err)
	}
	if _, err := executeTeamExportCert(ctx, person(), m.domain, "product", "", "", filepath.Join(kept, "product.json"), resolver, exportWrite); coded(err) != noTeamMembership {
		t.Fatalf("export the membership of a team they are not in: %v", err)
	}

	// The names taken in the team.
	rows, err := m.registry.ListCertificates(ctx, m.pin, m.domain, orgcreate.MainTeam, false, m.keys[orgcreate.MainTeam])
	if err != nil {
		t.Fatal(err)
	}
	h.rosters = map[string][]awid.RegistryCertificate{mainID: rows}
	listed, err := executePersonTeamMembers(ctx, person(), mainID, "", true, resolver)
	if err != nil || len(listed.Members) != 1 || listed.Members[0].Alias != "bea" || listed.Members[0].MemberDIDAW != selection.ID {
		t.Fatalf("the members of %s: %+v, %v", mainID, listed, err)
	}

	// The team's service, which its key signs at the registry.
	served, err := url.Parse(h.origin)
	if err != nil {
		t.Fatal(err)
	}
	base := "http://localhost:" + served.Port() + "/api"
	registry, err := registrysel.Client(resolver, m.pin)
	if err != nil {
		t.Fatal(err)
	}
	record := awid.NewTeamServerRecord(mainID, didOf(m.keys[orgcreate.MainTeam]), base, time.Now().UTC())
	signature, err := awid.SignTeamServerRecord(m.keys[orgcreate.MainTeam], record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.PublishTeamServerRecord(ctx, m.pin, m.domain, orgcreate.MainTeam, record, signature); err != nil {
		t.Fatalf("the service publishes the team's server: %v", err)
	}
	shown, err := executePersonTeamShowServer(ctx, person(), orgcreate.MainTeam, m.domain, resolver)
	if err != nil || shown.Status != "verified" || shown.TeamID != mainID || shown.ServerURL != base {
		t.Fatalf("the team's server record: %+v, %v", shown, err)
	}

	// Their machine, added through the service, issues the agent.
	added, err := executeHeldMachineAdd(ctx, selection, resolver, &bytes.Buffer{}, 10*time.Millisecond)
	if err != nil || added.Status != "added" {
		t.Fatalf("add the held person's machine: %+v, %v", added, err)
	}
	root, err := machineHomePath()
	if err != nil {
		t.Fatal(err)
	}
	machine := resolvedHome(t, root)
	seat, seatKey := localSeat(t, ctx)
	invitation, err := executeIDChildInvite(ctx, issuerSelection{Home: machine}, idChildInviteRequest{Kind: "agent", Recipient: "seat", Expires: time.Hour, Resolver: resolver})
	if err != nil {
		t.Fatalf("the machine invites its seat: %v", err)
	}
	requested, request, err := executeIDParentRequest(seat, idParentRequestInput{InvitationID: invitation.InvitationID, Parent: added.ID, Domain: selection.Domain})
	if err != nil {
		t.Fatalf("the seat requests: %v", err)
	}
	if _, err := executeIDChildReceive(ctx, issuerSelection{Home: machine}, request, resolver); err != nil {
		t.Fatalf("the machine receives: %v", err)
	}
	response, err := executeIDChildApprove(ctx, issuerSelection{Home: machine}, requested.RequestID, resolver)
	if err != nil {
		t.Fatalf("the machine approves its seat: %v", err)
	}
	requestFile, responseFile := filepath.Join(kept, "seat-request.json"), filepath.Join(kept, "seat-response.json")
	for path, raw := range map[string][]byte{requestFile: request, responseFile: response} {
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// The service mints the invitation as the person.
	envelope, _ := json.Marshal(map[string]any{"v": 1, "t": "aw_inv_seatMintBearerSecret", "a": base})
	h.mintToken = "aw_inv_v1_" + base64.RawURLEncoding.EncodeToString(envelope)
	h.minted = func(asked map[string]any) map[string]any {
		return map[string]any{
			"invite_id": "7d3c8a50-0000-4000-8000-000000000005", "team_id": mainID, "server_url": base,
			"subject_id": asked["subject_id"], "subject_did_key": asked["subject_did_key"], "creator_id": added.ID, "subject_issuer_domain": selection.Domain,
			"subject_kind": "agent", "identity_scope": "local", "issuer_kind": "agent", "issuer_did_key": "did:key:z6MkIssuer",
			"issuer_certificate_id": "issuer-certificate", "issuer_did_aw": nil, "alias_hint": asked["alias_hint"], "for_human": nil,
			"expires_at": "2026-12-31T00:00:00Z",
		}
	}
	poll := heldInvitePoll
	heldInvitePoll = 10 * time.Millisecond
	t.Cleanup(func() { heldInvitePoll = poll })
	name := ""
	invite := func(out string) (agentInviteOutput, error) {
		return executeAgentInvite(ctx, person(), agentInviteRequest{Service: base, Team: mainID, Request: requestFile, Response: responseFile, Out: out, Name: name}, resolver)
	}
	// The service signs only an invitation that names the agent.
	if _, err := invite(filepath.Join(kept, "unnamed-invitation")); err == nil || !strings.Contains(err.Error(), "--name is required") || len(h.mints) != 0 {
		t.Fatalf("a mint with no name: %v, after %d asks", err, len(h.mints))
	}
	name = "dev-1"
	// The service refuses: nothing is written.
	h.mintRefusal = "agent_not_under_own_computer"
	refusedFile := filepath.Join(kept, "refused-invitation")
	if _, err := invite(refusedFile); coded(err) != "agent_not_under_own_computer" {
		t.Fatalf("a mint the service refuses: %v", err)
	}
	if _, err := os.Lstat(refusedFile); !os.IsNotExist(err) {
		t.Fatalf("a refused mint left its file: %v", err)
	}
	h.mintRefusal = ""
	unwritten := func(what, path string) {
		t.Helper()
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("%s left its file: %v", what, err)
		}
		if left, _ := filepath.Glob(filepath.Join(kept, ".invitation-*")); len(left) != 0 {
			t.Fatalf("%s left %v", what, left)
		}
	}
	unwritten("a refused mint", refusedFile)
	// The service does not settle the mint within the command's limit: the
	// command stops asking, and writes nothing.
	limit := heldInviteLimit
	heldInviteLimit = 200 * time.Millisecond
	t.Cleanup(func() { heldInviteLimit = limit })
	h.mintStalls = true
	lateFile := filepath.Join(kept, "late-invitation")
	asks := len(h.mints)
	if _, err := invite(lateFile); coded(err) != "invitation_pending" || len(h.mints) != asks+1 {
		t.Fatalf("a mint the service does not settle: %v, after %d asks", err, len(h.mints)-asks)
	}
	unwritten("a mint not made in time", lateFile)
	// Asked again while that one is unsettled, the service gives no second
	// token.
	if _, err := invite(lateFile); coded(err) != "already_asking" || len(h.mints) != asks+1 {
		t.Fatalf("a second mint while the first is unsettled: %v, after %d asks", err, len(h.mints)-asks)
	}
	unwritten("a mint already asked", lateFile)
	h.mintStalls, h.mintSettled = false, true
	heldInviteLimit = limit
	// An issued answer that carries a token of its own is not the team
	// server's answer less its token.
	minted := h.minted
	h.minted = func(asked map[string]any) map[string]any {
		answer := minted(asked)
		answer["token"] = h.mintToken
		return answer
	}
	tokenFile := filepath.Join(kept, "tokened-invitation")
	if _, err := invite(tokenFile); coded(err) != "invitation_answer_invalid" {
		t.Fatalf("an issued answer with a token of its own: %v", err)
	}
	unwritten("an answer with a token of its own", tokenFile)
	h.minted = minted
	out := filepath.Join(kept, "invitation")
	invited, err := invite(out)
	if err != nil || invited.Status != "invited" || invited.TeamID != mainID || invited.SubjectID != seatKey || invited.InvitationFile != out || invited.AliasHint != "dev-1" {
		t.Fatalf("the held person's invitation of their agent: %+v, %v", invited, err)
	}
	asked := h.mints[len(h.mints)-1]
	if asked["subject_id"] != seatKey || asked["subject_did_key"] != seatKey || asked["subject_id_chain"] == nil || asked["alias_hint"] != "dev-1" || len(asked) != 4 {
		t.Fatalf("the service was asked to mint %v", asked)
	}
	info, err := os.Stat(out)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the invitation file: %v, %v", info, err)
	}
	if raw, err := os.ReadFile(out); err != nil || strings.TrimSpace(string(raw)) != h.mintToken {
		t.Fatalf("the invitation file holds another token (%v)", err)
	}

	// The agent's key is lost: it can sign no leave, and the person's
	// service takes it out of the team for them, asked in their session.
	// Asking again tells that it is done.
	if err := os.Remove(filepath.Join(seat.Root, "signing.key")); err != nil {
		t.Fatal(err)
	}
	h.agents = []string{"agent-certificate"}
	leave := func(certificate string) (teamRemoveMemberOutput, error) {
		return executeTeamLeave(ctx, seat, teamLeaveRequest{Team: orgcreate.MainTeam, Namespace: m.domain, CertificateID: certificate, Service: base}, resolver)
	}
	wait, poll := ownRemovalWait, ownRemovalPoll
	t.Cleanup(func() { ownRemovalWait, ownRemovalPoll = wait, poll })
	ownRemovalWait, ownRemovalPoll = 0, time.Millisecond
	for _, want := range []string{"pending", "left"} {
		if left, err := leave("agent-certificate"); err != nil || left.Status != want || !left.MemberKeyGone || left.TeamID != mainID || left.CertificateID != "agent-certificate" {
			t.Fatalf("the held person's removal of an agent whose key is gone, want %s: %+v, %v", want, left, err)
		}
	}
	if _, err := leave("somebody-elses"); coded(err) != "membership_unknown" || !strings.Contains(err.Error(), "this agent's key is gone, and it was not removed: the team's service knows no agent of yours") {
		t.Fatalf("the removal of another's agent: %v", err)
	}
	if !slices.Equal(h.removals, []string{"agent-certificate"}) {
		t.Fatalf("the service was asked to end %v", h.removals)
	}
}

// A person whose key is on this computer, in an organization they did not
// make here (an admin added them on the site), gives it its directory the
// same way. Their certificate of each team is the one the registry gives
// their own key, and it is kept in their record on this computer, so that
// they act in the team as after a creation (person-model build plan, C5).
func TestOrgCreateGivesAPersonWithTheirOwnKeyTheirOrganizationsDirectory(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	previous := teamServiceResolver
	teamServiceResolver = w.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previous })
	issuer, o := newHostedIssuer(t, w)
	selection := signInHosted(t, ctx, w, o)
	record, err := awconfig.LoadHumanRecord(selection.Domain, selection.ID)
	if err != nil {
		t.Fatal(err)
	}
	m := makeOnSite(t, ctx, w, siteMember{id: selection.ID, key: record.DIDKey, issuer: w.person.Domain, pin: w.pin,
		namespaceKey: w.person.NamespaceKey, resolver: teamServiceResolver}, "acme")
	main, admin := awid.BuildTeamID(m.domain, orgcreate.MainTeam), awid.BuildTeamID(m.domain, "admin")
	listed := map[string]any{"domain": m.domain, "registry_origin": w.pin, "person_id": selection.ID,
		"custody": "self", "admin_team_id": admin, "teams": []any{admin, main}}
	create := func(directory string) (int, string) {
		t.Helper()
		t.Chdir(directory)
		var stdout, stderr bytes.Buffer
		exit := runCLI([]string{"org", "create", "acme"}, &stdout, &stderr)
		return exit, stdout.String() + stderr.String()
	}

	// Listed for a person whose key the service holds, it is not theirs.
	held := map[string]any{}
	for k, v := range listed {
		held[k] = v
	}
	held["custody"] = "service"
	issuer.organizations = []map[string]any{held}
	refused := canonicalDir(t)
	if exit, said := create(refused); exit == 0 || !strings.Contains(said, "that person's key is kept elsewhere") {
		t.Fatalf("an organization listed in another custody: exit %d\n%s", exit, said)
	}
	if _, err := os.Stat(filepath.Join(refused, "aweb-org.yaml")); !os.IsNotExist(err) {
		t.Fatalf("the refused directory's settings: %v", err)
	}

	issuer.organizations = []map[string]any{listed}
	directory := canonicalDir(t)
	exit, said := create(directory)
	if exit != 0 || !strings.HasPrefix(said, "acme is ready, at "+m.domain+". Its settings are in aweb-org.yaml, in this directory.\n") {
		t.Fatalf("aweb org create acme: exit %d\n%s", exit, said)
	}
	if got, err := os.ReadFile(filepath.Join(directory, "aweb-org.yaml")); err != nil || string(got) != string(orgcreate.Definition("acme", m.domain, true)) {
		t.Fatalf("the directory's settings: %v\n%s", err, got)
	}
	// Their record holds the certificate of each team that the service
	// registered, and it exports as current: what `aweb spawn` reads.
	for _, team := range []string{"admin", orgcreate.MainTeam} {
		teamID := awid.BuildTeamID(m.domain, team)
		registered, err := awid.DecodeTeamCertificateHeader(m.certificates[teamID])
		if err != nil {
			t.Fatal(err)
		}
		p := noKeychain(t, "", "", &bytes.Buffer{})
		kept, person, err := selectedExport(ctx, p, m.domain, team, "")
		if err != nil || person == nil || person.ID != selection.ID || !person.HostedTeam || kept != registered.CertificateID {
			t.Fatalf("their certificate of %s on this computer: %q, want %q; %+v, %v", team, kept, registered.CertificateID, person, err)
		}
		out, err := executeTeamExportCert(ctx, p, m.domain, team, kept, "", filepath.Join(canonicalDir(t), "membership.json"), teamServiceResolver, exportWrite)
		if err != nil || out.Status != "exported" || out.TeamID != teamID || out.CertificateID != registered.CertificateID {
			t.Fatalf("their export of %s: %+v, %v", team, out, err)
		}
	}
	// The same command again changes nothing.
	if exit, again := create(directory); exit != 0 || again != said {
		t.Fatalf("aweb org create acme again: exit %d\n%s", exit, again)
	}
}
