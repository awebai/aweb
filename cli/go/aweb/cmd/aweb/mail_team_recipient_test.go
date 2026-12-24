package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

// Joan #3's original addressless person and helper, using the base's
// existing real-service setup from TestAgentAsksItsPerson.
func TestAgentStartsAThreadWithItsPerson(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	receipts := filepath.Join(t.TempDir(), "traffic.jsonl")
	w := newPersonTeamWorldWith(t, ctx, false, "AW_COMMAND_HTTP_RECEIPTS="+receipts).connected(t, ctx)
	prompts := 0
	w.asPerson(t, &prompts)
	t.Chdir(canonicalDir(t))
	machine, machineID, _ := w.person.machineUnderPerson(t, ctx)
	seat := w.person.seatUnderMachine(t, ctx, machine, machineID)
	joined(t, ctx, w.op, seat, "helper")
	person := w.person.Person
	asked := registryRequests{receipts: receipts}
	before := len(asked.since(t, 0))
	sent := runCommandLine(t, w.op.stack.TXTResolver(), seat.Root, "mail", "send", "--to-did", person.StableID,
		"--subject", "Here", "--body", "We are here.").thread(t)
	// The agent's own chain names the person, so one status read answers for
	// both.
	status := 0
	requests := asked.since(t, before)
	for _, request := range requests {
		if request == statusRead {
			status++
		}
	}
	if status != 1 {
		t.Fatalf("a send to one's person asked the registry for status %d times, want once:\n%s", status, counted(requests))
	}
	wantOrdinaryMailWake(t, ctx, personTerminal(w.person), w.op.teamID, sent)
	got := message(t, w.personRun(t, &prompts, "mail", "inbox").inbox(t), sent.MessageID)
	if got.Body != "We are here." || got.Subject != "Here" || got.ConversationID != sent.ConversationID ||
		got.VerificationStatus != awid.Verified || got.ToStableID != person.StableID || got.ToDID != person.DIDKey {
		t.Fatalf("the person received %+v", got)
	}

	// An addressless person in another team is absent from this roster.
	// Adding them to the sending team still cannot make them this agent's
	// responsible person.
	resolver := w.op.stack.TXTResolver()
	other := registeredPerson(t, ctx, w.op.stack, w.op.pin(t), w.op.domain, w.op.controller)
	if _, err := w.op.teamCreate(t, ctx, "other", resolver); err != nil {
		t.Fatal(err)
	}
	add := func(team string) {
		t.Helper()
		if _, err := executeTeamAddMember(ctx, resolvedHome(t, w.op.home), teamAddMemberRequest{
			Team: team, Namespace: w.op.domain, Registry: w.op.pin(t), DID: other.Person.DIDKey,
			DIDAW: other.Person.StableID, Global: true, Name: "other-person",
		}, resolver); err != nil {
			t.Fatal(err)
		}
	}
	add("other")
	refuses := func(id, want string, extra ...string) {
		t.Helper()
		args := append([]string{"mail", "send", "--to-did", id, "--subject", "Refused", "--body", "Zero effects"}, extra...)
		run := runCommandLine(t, resolver, seat.Root, args...)
		if run.exit == 0 || !strings.Contains(string(run.stdout)+string(run.stderr), want) {
			t.Fatalf("want %s: exit %d %s %s", want, run.exit, run.stdout, run.stderr)
		}
		if got := countMailPosts(t, receipts); got != 1 {
			t.Fatalf("refused send changed the service POST count, got %d", got)
		}
	}
	refuses(awid.ComputeStableID(newKey(t).Public().(ed25519.PublicKey)), "recipient_not_in_team")
	refuses(other.Person.StableID, "recipient_not_in_team")
	add("crew")
	refuses(other.Person.StableID, "recipient_address_required")
	refuses(person.StableID, "encrypted first contact", "--e2ee")
	refuses(person.StableID, "--conversation-id cannot be combined", "--conversation-id", sent.ConversationID)

	team := w.op.teamWorld(t)
	// The actual registry orders the roster by alias in the client output.
	// Exercise a second active certificate on either side of "person".
	for _, alias := range []string{"a-person-duplicate", "z-person-duplicate"} {
		duplicate, err := awid.SignTeamCertificate(team.teamKey, awid.TeamCertificateFields{
			Team: team.teamID, Alias: alias, MemberDIDAW: person.StableID,
			MemberDIDKey: person.DIDKey, IdentityScope: awid.IdentityModeGlobal,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := team.registry.RegisterCertificate(ctx, w.op.pin(t), team.domain, team.team, duplicate, team.teamKey); err != nil {
			t.Fatal(err)
		}
		refuses(person.StableID, "recipient_membership_ambiguous")
		if err := team.registry.RevokeCertificate(ctx, w.op.pin(t), team.domain, team.team, duplicate.CertificateID, team.teamKey); err != nil {
			t.Fatal(err)
		}
	}
	awaitMailFeed(t, ctx, w)
	var listed struct {
		Conversations []threadRun `json:"conversations"`
	}
	threads := w.personRun(t, &prompts, "mail", "threads")
	if err := json.Unmarshal(threads.stdout, &listed); err != nil || threads.exit != 0 ||
		len(listed.Conversations) != 1 || listed.Conversations[0].ConversationID != sent.ConversationID {
		t.Fatalf("a refused send changed the stored thread list: %d %s %s (%v)", threads.exit, threads.stdout, threads.stderr, err)
	}
	if inbox := w.personRun(t, &prompts, "mail", "inbox", "--show-all").inbox(t); len(inbox.Messages) != 1 || inbox.Messages[0].MessageID != sent.MessageID {
		t.Fatalf("a refused send changed the stored mail: %+v", inbox)
	}

	// The person is still the agent's own, but the team's certificate holds
	// another key than their current one.
	if err := team.registry.RevokeCertificate(ctx, w.op.pin(t), team.domain, team.team, w.certificateID, team.teamKey); err != nil {
		t.Fatal(err)
	}
	stale, err := awid.SignTeamCertificate(team.teamKey, awid.TeamCertificateFields{
		Team: team.teamID, Alias: "person", MemberDIDAW: person.StableID,
		MemberDIDKey: didOf(newKey(t)), IdentityScope: awid.IdentityModeGlobal,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := team.registry.RegisterCertificate(ctx, w.op.pin(t), team.domain, team.team, stale, team.teamKey); err != nil {
		t.Fatal(err)
	}
	refuses(person.StableID, "recipient_key_changed")
}

// A registry that has no such identity answered: the send is refused for good.
// Any other failed read says nothing of the identity, and the send can be made
// again.
func TestRegistryUnanswered(t *testing.T) {
	for status, want := range map[int]bool{
		http.StatusNotFound: false, http.StatusGone: false,
		http.StatusTooManyRequests: true, http.StatusServiceUnavailable: true,
	} {
		if got := registryUnanswered(fmt.Errorf("read: %w", &awid.RegistryError{StatusCode: status})); got != want {
			t.Errorf("a registry's %d: unanswered %v, want %v", status, got, want)
		}
	}
	if !registryUnanswered(errors.New("connection reset")) {
		t.Error("a broken connection counts as an answer")
	}
	if registryUnanswered(nil) {
		t.Error("a verification with no failed read counts as unanswered")
	}
}

func TestMailSendToAnAddressedTeammateByStableID(t *testing.T) {
	for _, rotated := range []bool{false, true} {
		name := "original key"
		if rotated {
			name = "reissued key"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
			defer cancel()
			receipts := filepath.Join(t.TempDir(), "traffic.jsonl")
			w := newPersonTeamWorldWith(t, ctx, false, "AW_COMMAND_HTTP_RECEIPTS="+receipts)
			resolver := w.op.stack.TXTResolver()
			person := w.person.Person
			id := person.StableID
			registry, err := registrysel.Client(resolver, person.RegistryURL)
			if err != nil {
				t.Fatal(err)
			}
			address := w.person.Domain + "/person"
			if _, err := registry.RegisterAddressAt(ctx, person.RegistryURL, w.person.Domain, "person", id, person.DIDKey, w.person.NamespaceKey); err != nil {
				t.Fatal(err)
			}
			reissueMailPersonMembership(t, ctx, &w, address)
			refuses := func(r commandRun, want string) {
				t.Helper()
				if r.exit == 0 || !strings.Contains(string(r.stdout), want) {
					t.Fatalf("want %q before submission: exit %d %s %s", want, r.exit, r.stdout, r.stderr)
				}
				if got := countMailPosts(t, receipts); got != 0 {
					t.Fatalf("refused selection submitted %d mail requests", got)
				}
			}
			args := []string{"mail", "send", "--to-did", id, "--subject", "Here", "--body", "A verified teammate"}
			if rotated {
				if err := registry.Resolver.SetIdentityRegistryURL(person.RegistryURL, w.person.Domain); err != nil {
					t.Fatal(err)
				}
				oldDID := person.DIDKey
				if got := registry.Resolver.VerifyStableIdentityCurrent(ctx, address, id, oldDID); got.Outcome != awid.StableIdentityVerified {
					t.Fatalf("could not populate the old key cache: %+v", got)
				}
				blob, err := w.person.Keychain.LoadHumanKey(id)
				if err != nil {
					t.Fatal(err)
				}
				old, err := awid.ImportHumanKeyBackup(blob, []byte(personPassphrase))
				if err != nil {
					t.Fatal(err)
				}
				next := newKey(t)
				if _, err := registry.RotateDIDKey(ctx, person.RegistryURL, id, old, next); err != nil {
					t.Fatal(err)
				}
				person.DIDKey = didOf(next)
				if cached := registry.Resolver.VerifyStableIdentityCurrent(ctx, address, id, oldDID); cached.Outcome != awid.StableIdentityVerified || cached.CurrentDIDKey != oldDID {
					t.Fatalf("expected the old roster key to still match the cache: %+v", cached)
				}
				if fresh := registry.VerifyFreshStableIdentityAt(ctx, person.RegistryURL, id); fresh.Outcome != awid.StableIdentityVerified || fresh.CurrentDIDKey != person.DIDKey {
					t.Fatalf("fresh identity read missed the rotation: %+v", fresh)
				}
				refuses(w.agentRun(t, args...), "recipient_address_mismatch")
				if err := awid.InstallHumanKey(w.person.Keychain, id, next, []byte(personPassphrase)); err != nil {
					t.Fatal(err)
				}
				if err := awconfig.SaveHumanRecord(person); err != nil {
					t.Fatal(err)
				}
				reissueMailPersonMembership(t, ctx, &w, address)
			}
			w = w.connected(t, ctx)
			awaitMailFeed(t, ctx, w)
			prompts := 0
			w.asPerson(t, &prompts)
			t.Chdir(canonicalDir(t))
			sent := w.agentRun(t, args...).thread(t)
			wantOrdinaryMailWake(t, ctx, personTerminal(w.person), w.op.teamID, sent)
			got := message(t, w.personRun(t, &prompts, "mail", "inbox").inbox(t), sent.MessageID)
			if got.ToStableID != id || got.ToDID != person.DIDKey || got.ConversationID != sent.ConversationID || got.VerificationStatus != awid.Verified {
				t.Fatalf("recipient binding %+v", got)
			}
			if got := countMailPosts(t, receipts); got != 1 {
				t.Fatalf("one new message should submit once, got %d", got)
			}
		})
	}
}

func TestMailSendToItsPersonAtAnOutsideIssuer(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	receipts := filepath.Join(t.TempDir(), "traffic.jsonl")
	w := newFoundedWorld(t, ctx, "AW_COMMAND_HTTP_RECEIPTS="+receipts)
	_, teamID, _ := w.mailing(t, ctx)
	if w.person.Domain == w.domain {
		t.Fatal("fixture requires a different issuer from the sending team")
	}
	owner := w.person
	owner.Stack.RegistryURL = w.pin
	resolver := w.stack.TXTResolver()
	controller := founderTeamController(w.home, resolver)
	id := owner.Person.StableID
	invited, err := inviteToTeam(ctx, teamInviteRequest{Recipient: id, HumanDomain: owner.Domain, Team: teamID, Name: "person"}, resolver, controller)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeTeamJoin(ctx, personTerminal(owner), invited.Invitation, resolver); err != nil {
		t.Fatal(err)
	}
	if _, err := executePersonConnect(ctx, personTerminal(owner), w.stack.ServerURL, teamID, resolver); err != nil {
		t.Fatal(err)
	}
	machine, machineID, _ := owner.machineUnderPerson(t, ctx)
	seat := owner.seatUnderMachine(t, ctx, machine, machineID)
	added, err := addTeamMember(ctx, teamAddMemberRequest{Team: "admin", Namespace: w.domain,
		DID: didKeyOfHome(t, seat), Name: "outside-owner-helper", Local: true}, resolver, controller)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeTeamFetchCert(ctx, seat, w.domain, "admin", added.CertificateID, false, resolver); err != nil {
		t.Fatal(err)
	}
	if _, err := executeWorkspaceConnect(ctx, seat, w.stack.ServerURL, teamID, resolver); err != nil {
		t.Fatal(err)
	}
	args := []string{"mail", "send", "--to-did", id, "--subject", "Here", "--body", "The issuer differs"}
	badDNS := unavailableMailRecipientDNS{resolver, awid.AWIDTXTName(owner.Domain)}
	failed := runCommandLine(t, badDNS, seat.Root, args...)
	if failed.exit == 0 || !strings.Contains(string(failed.stdout)+string(failed.stderr), awid.AWIDTXTName(owner.Domain)) || countMailPosts(t, receipts) != 0 {
		t.Fatalf("unavailable outside issuer must refuse before submission: %d %s %s", failed.exit, failed.stdout, failed.stderr)
	}
	sent := runCommandLine(t, resolver, seat.Root, args...).thread(t)
	wantOrdinaryMailWake(t, ctx, personTerminal(owner), teamID, sent)
	var out, diagnostics bytes.Buffer
	code := runCLI([]string{"mail", "inbox", "--team", teamID, "--human", id, "--human-domain", owner.Domain, "--json"}, &out, &diagnostics)
	got := message(t, (commandRun{stdout: out.Bytes(), stderr: diagnostics.Bytes(), exit: code}).inbox(t), sent.MessageID)
	if got.ToStableID != id || got.ToDID != owner.Person.DIDKey || got.ConversationID != sent.ConversationID || got.VerificationStatus != awid.Verified {
		t.Fatalf("recipient binding %+v", got)
	}
}

func awaitMailFeed(t *testing.T, ctx context.Context, w personTeamWorld) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	ready := time.NewTicker(100 * time.Millisecond)
	defer ready.Stop()
	for {
		read := w.agentRun(t, "mail", "inbox", "--count-only")
		if read.exit == 0 {
			return
		}
		if !strings.Contains(string(read.stdout)+string(read.stderr), "standing is ahead of the applied feed") {
			t.Fatalf("check the sender's readiness: %s %s", read.stdout, read.stderr)
		}
		// The real fixture's follower applies certificate revocations
		// asynchronously. Wait for a read to admit the new feed sequence
		// before attempting the one message submission.
		select {
		case <-ready.C:
		case <-ctx.Done():
			t.Fatal("the fixture did not apply the team revocation feed before sending")
		}
	}
}

func reissueMailPersonMembership(t *testing.T, ctx context.Context, w *personTeamWorld, address string) {
	t.Helper()
	team := w.op.teamWorld(t)
	if err := team.registry.RevokeCertificate(ctx, w.op.pin(t), team.domain, team.team, w.certificateID, team.teamKey); err != nil {
		t.Fatal(err)
	}
	person := w.person.Person
	issued, err := executeTeamAddMember(ctx, resolvedHome(t, w.op.home), teamAddMemberRequest{
		Team: team.team, Namespace: team.domain, Address: address, Name: "person", DID: person.DIDKey,
		DIDAW: person.StableID, Global: true, Registry: w.op.pin(t),
	}, w.op.stack.TXTResolver())
	if err != nil {
		t.Fatal(err)
	}
	w.certificateID = issued.CertificateID
}

func wantOrdinaryMailWake(t *testing.T, ctx context.Context, person *personSelection, teamID string, sent threadRun) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	client, err := personMessaging(ctx, person, teamID, "events stream")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	deadline, _ := ctx.Deadline()
	stream, err := client.EventStream(ctx, deadline)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	for {
		event, err := stream.Next(ctx)
		if err != nil {
			t.Fatalf("ordinary mail wake: %v", err)
		}
		if event.Type == awid.AgentEventActionableMail && event.ConversationID == sent.ConversationID && event.MessageID == sent.MessageID {
			return
		}
	}
}

type unavailableMailRecipientDNS struct {
	awid.TXTResolver
	name string
}

func (r unavailableMailRecipientDNS) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if strings.TrimSuffix(name, ".") == r.name {
		return nil, &net.DNSError{Name: name, Err: "fixture authority unavailable", IsTimeout: true}
	}
	return r.TXTResolver.LookupTXT(ctx, name)
}

func countMailPosts(t *testing.T, receipts string) int {
	t.Helper()
	raw, err := os.ReadFile(receipts)
	if err != nil {
		t.Fatal(err)
	}
	posts := 0
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte{'\n'}) {
		var request struct{ Service, Method, Path string }
		if err := json.Unmarshal(line, &request); err != nil {
			t.Fatal(err)
		}
		if request.Service == "server" && request.Method == "POST" && strings.HasSuffix(request.Path, "/v1/messages") {
			posts++
		}
	}
	return posts
}

func TestMailStableRecipientRejectsBothOrdersOfAnAmbiguousRoster(t *testing.T) {
	const id = "did:aw:recipient"
	const team = "crew:example.test"
	one := teamMemberItem{TeamID: team, CertificateID: "first", MemberDIDAW: id, MemberDIDKey: didOf(newKey(t)), IdentityScope: awid.IdentityModeGlobal}
	two := one
	two.CertificateID = "second"
	two.MemberDIDKey = didOf(newKey(t))
	for _, members := range [][]teamMemberItem{{one, two}, {two, one}, {one, one}} {
		_, err := mailTeamMember(teamMembersOutput{TeamID: team, Members: members}, team, id)
		var refusal *refusal
		if !errors.As(err, &refusal) || refusal.code != "recipient_membership_ambiguous" {
			t.Fatalf("expected ambiguity for both roster orders and repeated records, got %v", err)
		}
	}
}
