package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/idexchange"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/standingregistry"
)

// Registered and admitted fixtures exercise the native worker independently
// of the commands that create and apply a permanent declaration.
type permanentMailWorld struct {
	ctx            context.Context
	w              *teamWorld
	resident       standinghome.Home
	senderTeam     *teamWorld
	sender         standinghome.Home
	target         awconfig.WorktreeIdentity
	ownerID        string
	enrolledIssuer string
	cli            string
	cwd            string
	receipts       string
	custodySocket  string
}

func newPermanentMailWorld(t *testing.T, separate bool, provision func(*testing.T, permanentMailWorld) (standinghome.Home, string)) permanentMailWorld {
	t.Helper()
	t.Setenv("HOME", canonicalDir(t))
	t.Setenv("APP_ENV", "development")
	t.Setenv("AWEB_FEDERATION_TEST", "1")
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)
	cli, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	senderDomain, senderController := freshDomain(t), newKey(t)
	receipts := filepath.Join(t.TempDir(), "requests.jsonl")
	settings := []string{"AW_COMMAND_SERVER_HOST=localhost", "AW_COMMAND_HTTP_RECEIPTS=" + receipts,
		"AW_COMMAND_PEER_DOMAIN=" + senderDomain, "AW_COMMAND_PEER_CONTROLLER=" + didOf(senderController)}
	if separate {
		settings = append(settings, "AW_COMMAND_PEER_SERVICE=true")
	} else {
		settings = append(settings, "AW_COMMAND_SERVER_MOUNT=/api")
	}
	w := newTeamWorld(t, ctx, settings...)
	registerTeamService(t, w.stack.ServerURL, w.teamID, w.teamKey)
	w.publishServer(t, ctx, w.stack.ServerURL)

	// A different namespace controller, team key, address and membership.
	s := &teamWorld{
		stack: w.stack, registry: w.registry, domain: senderDomain, team: "crew",
		teamID: awid.BuildTeamID(senderDomain, "crew"), teamKey: newKey(t), namespaceKey: senderController,
	}
	if separate {
		s.stack.ServerURL = w.stack.PeerServerURL
		if s.stack.ServerURL == "" || s.stack.ServerURL == w.stack.ServerURL {
			t.Fatal("expected two distinct service origins")
		}
	}
	if _, err := s.registry.RegisterNamespaceAt(ctx, s.stack.RegistryURL, s.domain, didOf(s.namespaceKey), s.namespaceKey); err != nil {
		t.Fatal(err)
	}
	if _, err := standingregistry.CreateTeam(ctx, s.stack.TXTResolver(), s.stack.RegistryURL, s.domain, s.team, "Sender", didOf(s.teamKey), s.namespaceKey); err != nil {
		t.Fatal(err)
	}
	registerTeamService(t, s.stack.ServerURL, s.teamID, s.teamKey)
	s.publishServer(t, ctx, s.stack.ServerURL)
	if separate {
		for _, team := range []*teamWorld{w, s} {
			if _, err := team.registry.UpdateNamespaceDeliveryOriginAt(ctx, team.stack.RegistryURL,
				team.domain, team.namespaceKey, team.stack.ServerURL); err != nil {
				t.Fatalf("publish namespace delivery origin: %v", err)
			}
		}
	}
	sender, _, _ := registeredMember(t, ctx, s, "sender", "agent")

	world := permanentMailWorld{
		ctx: ctx, w: w, senderTeam: s, sender: sender,
		cli: cli, cwd: canonicalDir(t), receipts: receipts,
	}
	world.resident, world.ownerID = provision(t, world)
	world.target = readPermanentMailIdentity(t, world.resident)
	return world
}

func admittedMailResident(t *testing.T, world permanentMailWorld) (standinghome.Home, string) {
	t.Helper()
	ownerHome, ownerKey, _ := registeredMember(t, world.ctx, world.w, "owner", "human")
	owner := readPermanentMailIdentity(t, ownerHome)
	ownerChain, err := standinghome.LoadInstalledChain(ownerHome.Root)
	if err != nil {
		t.Fatal(err)
	}
	resident, _, _ := registeredMemberUnder(t, world.ctx, world.w, "resident", "agent", &idHolder{
		id: owner.StableID, didKey: owner.DID, key: ownerKey, chain: ownerChain,
	})
	return resident, owner.StableID
}

func readPermanentMailIdentity(t *testing.T, home standinghome.Home) awconfig.WorktreeIdentity {
	t.Helper()
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return *identity
}

func (p permanentMailWorld) runMailCLI(t *testing.T, home, team string, args ...string) awebRun {
	t.Helper()
	argv := []string{"--identity-home", home}
	if team != "" {
		argv = append(argv, "--team", team)
	}
	argv = append(argv, args...)
	env := []string{
		clientZoneEnv + "=" + p.w.stack.zoneAddress(),
		"HTTP_PROXY=http://127.0.0.1:9", "HTTPS_PROXY=http://127.0.0.1:9",
		"NO_PROXY=localhost,127.0.0.1," + teamRegistryHost,
	}
	return runAweb(t, p.ctx, p.cli, p.cwd, "http://127.0.0.1:9", env, append(argv, "--json")...)
}

func (p permanentMailWorld) mintMailSeatAt(t *testing.T, home string) aweb.IdentityGrantView {
	t.Helper()
	var minted grantMintAnswer
	args := []string{"id", "grant", "mint", "--scope", "mail.read,mail.send", "--ttl", "5m", "--out", home}
	if p.custodySocket != "" {
		args = append(args, "--custody-socket", p.custodySocket)
	}
	requireMailCLIAnswer(t, "resident mints the mail grant", p.runMailCLI(t, p.resident.Root, p.w.teamID, args...), &minted)
	t.Cleanup(func() {
		if p.readGrant(t, minted.GrantID).Status == "active" {
			p.revokeMailSeat(t, minted.GrantID)
		}
	})
	state, err := awconfig.LoadGrantHome(home)
	if err != nil {
		t.Fatal(err)
	}
	row := p.readGrant(t, minted.GrantID)
	if state.GrantID == "" || state.GrantID != minted.GrantID || row.Status != "active" ||
		row.GrantDIDKey == "" || row.GrantDIDKey == p.target.DID ||
		state.TeamID != p.w.teamID || state.Subject.DIDAW != p.target.StableID ||
		state.Subject.Address != p.target.Address || state.Custody.SocketPath != p.custodySocket ||
		!slices.Equal(state.Scopes, []string{"mail.read", "mail.send"}) {
		t.Fatal("native mint did not produce an active mail grant for the addressed resident and team")
	}
	checkMailSeatFiles(t, home)
	return row
}

func checkMailSeatFiles(t *testing.T, home string) {
	t.Helper()
	entries, err := os.ReadDir(home)
	if err != nil {
		t.Fatal(err)
	}
	var grantFiles []string
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			t.Fatalf("non-regular worker file %q", entry.Name())
		}
		// Allow the worker's public registry pin alongside the grant files.
		if entry.Name() != "grant-registry.json" {
			grantFiles = append(grantFiles, entry.Name())
		}
	}
	if !slices.Equal(grantFiles, []string{standinghome.GrantSigningKeyFile, standinghome.GrantFile, standinghome.MarkerFile}) {
		t.Fatalf("worker home contains files beyond the grant seat binding: %v", grantFiles)
	}
}

func (p permanentMailWorld) readGrant(t *testing.T, id string) aweb.IdentityGrantView {
	t.Helper()
	var row aweb.IdentityGrantView
	requireMailCLIAnswer(t, "resident reads grant status",
		p.runMailCLI(t, p.resident.Root, p.w.teamID, "id", "grant", "show", id), &row)
	if row.GrantID != id || row.TeamID != p.w.teamID || row.SubjectDIDAW != p.target.StableID {
		t.Fatal("grant status identifies a different grant, team or resident")
	}
	return row
}

func (p permanentMailWorld) revokeMailSeat(t *testing.T, id string) {
	t.Helper()
	run := p.runMailCLI(t, p.resident.Root, p.w.teamID, "id", "grant", "revoke", id, "--expect-subject", "resident")
	answer := decodeGrantRevoke(t, run)
	release := answer.Release
	if run.exit != 0 || answer.Status != "revoked" || answer.GrantID != id || answer.RevokedAt == "" ||
		release.Effect != "revoke_grant" || release.Outcome != releaseConfirmed || release.TeamID != p.w.teamID ||
		release.Target.GrantID != id || release.Subject.StableID != p.target.StableID {
		t.Fatalf("revoke did not confirm the exact resident, team and grant: %s", run.stdout)
	}
}

func requireMailCLIAnswer(t *testing.T, step string, run awebRun, answer any) {
	t.Helper()
	if run.exit != 0 {
		t.Fatalf("%s: exit %d: %s %s", step, run.exit, run.stdout, run.stderr)
	}
	if err := json.Unmarshal(run.stdout, answer); err != nil {
		t.Fatalf("%s: decode answer: %v", step, err)
	}
}

func (p permanentMailWorld) sendMail(t *testing.T, body string) sendAnswer {
	t.Helper()
	var sent sendAnswer
	requireMailCLIAnswer(t, "mail to the exact address", p.runMailCLI(t, p.sender.Root, p.senderTeam.teamID,
		"mail", "send", "--plaintext", "--to-address", p.target.Address, "--subject", "Permanent agent", "--body", body), &sent)
	if sent.MessageID == "" || sent.ConversationID == "" {
		t.Fatal("sender received no message and conversation receipt")
	}
	return sent
}

func (p permanentMailWorld) checkDeliveryRoute(t *testing.T, want string) {
	t.Helper()
	data, err := os.ReadFile(p.receipts)
	if err != nil {
		t.Fatal(err)
	}
	var federation []string
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		var event struct {
			Service, Method, Path string
			Status                int
		}
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			t.Fatal(err)
		}
		if event.Method == "POST" && event.Path == "/v1/federation/messages" {
			if event.Status != 200 {
				t.Fatalf("federation ingress at %s returned %d", event.Service, event.Status)
			}
			federation = append(federation, event.Service)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(federation, ","); got != want {
		t.Fatalf("federation receivers: got %q, want %q", got, want)
	}
}

func (p permanentMailWorld) workerInbox(t *testing.T, seat string, args ...string) awid.InboxResponse {
	t.Helper()
	var inbox awid.InboxResponse
	requireMailCLIAnswer(t, "active grant inbox",
		p.runMailCLI(t, seat, p.w.teamID, append([]string{"mail", "inbox"}, args...)...), &inbox)
	return inbox
}

func (p permanentMailWorld) checkIncoming(t *testing.T, inbox awid.InboxResponse, sent sendAnswer, body string) {
	t.Helper()
	got := message(t, inbox, sent.MessageID)
	sender := readPermanentMailIdentity(t, p.sender)
	if got.VerificationStatus != awid.Verified || got.Body != body || got.ConversationID != sent.ConversationID ||
		got.FromStableID != sender.StableID || got.FromDID != sender.DID ||
		got.ToStableID != p.target.StableID || got.ToAddress != p.target.Address {
		t.Fatalf("worker did not receive verified addressed mail in the original conversation: %+v", got)
	}
}

func (p permanentMailWorld) checkResident(t *testing.T) string {
	t.Helper()
	signed, err := standinghome.LoadSignedService(p.resident, p.w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	subject := awid.IDChainSubject{
		ID: p.target.StableID, DIDKey: p.target.DID,
		TeamMemberDIDAW: signed.Certificate.MemberDIDAW, TeamMemberDIDKey: signed.Certificate.MemberDIDKey,
	}
	leaf, registered, err := standinghome.RegisteredCertificate(&p.target, signed.Chain)
	if err != nil || !registered || leaf.Kind() != awid.IDCertificateKindAgent ||
		leaf.Parent().Kind() != awid.IDParentKindIdentity || leaf.Parent().ID() != p.ownerID {
		t.Fatalf("registered resident leaf does not name its exact immediate owner: %v", err)
	}
	issuer := leaf.Domain()
	if p.enrolledIssuer != "" && (issuer != p.enrolledIssuer || issuer == p.w.domain) {
		t.Fatalf("resident issuer %q differs from enrollment issuer %q or equals the organization", issuer, p.enrolledIssuer)
	}
	evidence := idexchange.StatusAt(p.w.registry, p.w.stack.TXTResolver(), p.target.RegistryURL).
		IDChainEvidence(p.ctx, signed.Chain, subject, issuer)
	verdict := awid.CheckIDChain(signed.Chain, subject, evidence, issuer)
	if verdict.Outcome != awid.IDChainOutcomeNearestHuman || verdict.HumanID == nil || *verdict.HumanID != p.ownerID ||
		verdict.IdentityValid == nil || !*verdict.IdentityValid {
		t.Fatalf("resident's registered chain did not verify its named owner: %+v", verdict)
	}
	address, _, err := p.w.registry.GetNamespaceAddressAt(p.ctx, p.w.stack.RegistryURL, p.w.domain, strings.TrimPrefix(p.target.Address, p.w.domain+"/"))
	if err != nil || address.DIDAW != p.target.StableID || address.CurrentDIDKey != p.target.DID {
		t.Fatalf("resident's registered address changed: %+v (%v)", address, err)
	}
	cert := signed.Certificate
	if cert.Team != p.w.teamID || cert.MemberDIDAW != p.target.StableID || cert.MemberDIDKey != p.target.DID ||
		(cert.MemberAddress != "" && cert.MemberAddress != p.target.Address) ||
		signed.Base != p.w.stack.ServerURL || signed.Registry != p.w.stack.RegistryURL {
		t.Fatal("resident membership, registered address or mounted service does not match the installed team")
	}
	if p.enrolledIssuer != "" {
		_, origin, err := awid.CanonicalTeamServerURL(signed.Base)
		if err != nil || address.Domain+"/"+address.Name != p.target.Address ||
			address.Delivery == nil || address.Delivery.Origin != origin {
			t.Fatalf("resident delivery no longer matches the organization's signed service: %v", err)
		}
	}
	if err := p.w.registry.CheckCurrentTeamCertificate(p.ctx, awid.CurrentTeamCertificateCheck{
		RegistryURL: signed.Registry, Certificate: cert,
	}); err != nil {
		t.Fatalf("resident membership did not verify: %v", err)
	}
	return signed.Certificate.CertificateID
}

func (p permanentMailWorld) checkUnrelatedLocalMail(t *testing.T, private sendAnswer) {
	t.Helper()
	local, _, _ := member(t, p.ctx, p.w, "local")
	peer, key, _ := member(t, p.ctx, p.w, "local-peer")
	var missing cliErrorEnvelope
	for index, id := range []string{"00000000-0000-4000-8000-000000000001", private.MessageID} {
		run := p.runMailCLI(t, local.Root, p.w.teamID, "mail", "show", "--message-id", id)
		var answer cliErrorEnvelope
		var content mailShowAnswer
		if run.exit != 2 || json.Unmarshal(run.stdout, &answer) != nil ||
			json.Unmarshal(run.stdout, &content) != nil || len(content.Messages) != 0 {
			t.Fatalf("unrelated local member learned about the private message: %s", run.stdout)
		}
		if index == 0 {
			missing = answer
		} else if answer.Error.Code != missing.Error.Code || answer.Error.HTTPStatus != missing.Error.HTTPStatus ||
			answer.Error.Detail != missing.Error.Detail {
			t.Fatal("local member can distinguish an inaccessible message from a missing one")
		}
	}

	const sameTeamBody = "Ordinary local mail"
	sent := decodeSend(t, p.runMailCLI(t, peer.Root, p.w.teamID, "mail", "send",
		"--to", "local", "--plaintext", "--subject", "Local control", "--body", sameTeamBody))
	var inbox awid.InboxResponse
	requireMailCLIAnswer(t, "local mail inbox", p.runMailCLI(t, local.Root, p.w.teamID, "mail", "inbox"), &inbox)
	got := message(t, inbox, sent.MessageID)
	if got.Body != sameTeamBody || got.VerificationStatus != awid.Verified || got.FromDID != didOf(key) {
		t.Fatalf("ordinary local mail did not arrive verified: %+v", got)
	}
}

// This focused test uses the same CLI and fixture as the two-run journey.
// It can qualify the worker inbox increment before reply and launch land.
func TestPermanentAgentMailInbox(t *testing.T) {
	t.Run("same-service", func(t *testing.T) {
		checkPermanentConversation(t, newPermanentMailWorld(t, false, admittedMailResident), false)
	})
	t.Run("separate-services", func(t *testing.T) {
		checkPermanentConversation(t, newPermanentMailWorld(t, true, admittedMailResident), false)
	})
}

func checkPermanentConversation(t *testing.T, p permanentMailWorld, reply bool) {
	t.Helper()
	separate := p.senderTeam.stack.ServerURL != p.w.stack.ServerURL
	const body = "Message for the permanent resident"
	sent := p.sendMail(t, body)
	p.checkUnrelatedLocalMail(t, sent)
	if separate {
		p.checkDeliveryRoute(t, "server")
	} else {
		p.checkDeliveryRoute(t, "")
	}
	seat := seatPath(t)
	certificate := p.checkResident(t)
	first := p.mintMailSeatAt(t, seat)
	p.checkIncoming(t, p.workerInbox(t, seat), sent, body)
	if reply {
		p.checkReply(t, seat, sent)
	}
	p.revokeMailSeat(t, first.GrantID)
	revoked := p.runMailCLI(t, seat, p.w.teamID, "mail", "inbox", "--show-all")
	var refusal cliErrorEnvelope
	var response awid.InboxResponse
	if revoked.exit != 2 || json.Unmarshal(revoked.stdout, &refusal) != nil ||
		refusal.Error.HTTPStatus != 403 || json.Unmarshal(revoked.stdout, &response) != nil || len(response.Messages) != 0 {
		t.Fatalf("revoked worker did not refuse the mailbox without content: %s", revoked.stdout)
	}

	const queued = "Message queued between permanent runs"
	secondMail := decodeSend(t, p.runMailCLI(t, p.sender.Root, p.senderTeam.teamID, "mail", "send",
		"--conversation-id", sent.ConversationID, "--plaintext", "--body", queued))
	next := seatPath(t)
	second := p.mintMailSeatAt(t, next)
	if second.GrantID == first.GrantID || second.GrantDIDKey == first.GrantDIDKey ||
		p.checkResident(t) != certificate {
		t.Fatal("the next run must mint a distinct grant and session key and retain the resident membership")
	}
	if secondMail.ConversationID != sent.ConversationID {
		t.Fatal("queued mail did not continue the original conversation")
	}
	p.checkIncoming(t, p.workerInbox(t, next), secondMail, queued)
	p.checkIncoming(t, p.workerInbox(t, next, "--show-all"), sent, body)
	checkMailSeatFiles(t, seat)
	checkMailSeatFiles(t, next)
	switch {
	case separate && reply:
		p.checkDeliveryRoute(t, "server,peer_server,server")
	case separate:
		p.checkDeliveryRoute(t, "server,server")
	default:
		p.checkDeliveryRoute(t, "")
	}
}

func (p permanentMailWorld) checkReply(t *testing.T, seat string, sent sendAnswer) {
	t.Helper()
	const reply = "Answer from the permanent resident"
	var answered sendAnswer
	requireMailCLIAnswer(t, "active grant reply", p.runMailCLI(t, seat, p.w.teamID,
		"mail", "reply", sent.MessageID, "--plaintext", "--body", reply), &answered)
	if answered.MessageID == "" || answered.ConversationID != sent.ConversationID {
		t.Fatal("worker did not reply in the original conversation")
	}
	var inbox awid.InboxResponse
	requireMailCLIAnswer(t, "sender reads the reply", p.runMailCLI(t, p.sender.Root, p.senderTeam.teamID, "mail", "inbox"), &inbox)
	got := message(t, inbox, answered.MessageID)
	if got.VerificationStatus != awid.Verified || got.Body != reply || got.ConversationID != sent.ConversationID ||
		got.FromStableID != p.target.StableID || got.FromAddress != p.target.Address || got.FromDID != p.target.DID {
		t.Fatalf("sender did not receive a verified reply from the permanent resident: %+v", got)
	}
}
