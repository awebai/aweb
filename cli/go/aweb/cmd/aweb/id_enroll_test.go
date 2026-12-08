package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

const testVerifierOrigin = "https://verifier.example.test/api"

// sdkStatement signs a mailbox-verification statement with the SDK's
// builder (awid.mailbox_verification), as the issuer's verifier does once
// its emailed-code check of the request's key has passed.
const sdkStatement = `
import asyncio, base64, json, sys
from datetime import UTC, datetime, timedelta
from nacl.signing import SigningKey
from awid.did import did_from_public_key
from awid.mailbox_verification import build_mailbox_statement

asked = json.load(sys.stdin)
seed = SigningKey(bytes.fromhex(asked["seed"]))
did = did_from_public_key(bytes(seed.verify_key))
now = datetime.now(UTC)
statement = asyncio.run(build_mailbox_statement(
    verifier=asked["verifier"], audience=asked["audience"],
    request=base64.urlsafe_b64decode(asked["request"] + "=" * (-len(asked["request"]) % 4)),
    address=asked["address"], verified_at=now, expires_at=now + timedelta(hours=24),
    signer=lambda payload: (did, seed.sign(payload).signature)))
sys.stdout.buffer.write(statement)
`

// sdkVerifier stands where the verifier's emailed-code exchange is: it
// signs the statement for the request it is given, or for Request when set,
// with Key, and counts the statements it gave.
type sdkVerifier struct {
	t       *testing.T
	Key     ed25519.PrivateKey
	Request []byte
	Down    bool
	Given   int
}

func (v *sdkVerifier) Statement(_ context.Context, inv idInvitation, _ *personSelection, request []byte) ([]byte, error) {
	if v.Down {
		return nil, verifierUnavailable(inv, "could not be reached (test)")
	}
	if v.Request != nil {
		request = v.Request
	}
	asked, err := json.Marshal(map[string]string{
		"seed": hex.EncodeToString(v.Key.Seed()), "verifier": inv.Verifier, "audience": inv.Issuer,
		"request": base64.RawURLEncoding.EncodeToString(request), "address": inv.Recipient,
	})
	if err != nil {
		return nil, err
	}
	command := exec.Command("uv", "run", "--offline", "--frozen", "--project", keyHolderProject(v.t), "python", "-I", "-c", sdkStatement)
	command.Stdin = bytes.NewReader(asked)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	statement, err := command.Output()
	if err != nil {
		v.t.Fatalf("the SDK statement builder: %v: %s", err, stderr.String())
	}
	v.Given++
	return statement, nil
}

// issuanceWorld is Acme's holder-signed domain with Alice, its registered
// first person, on her machine, and Bob on his.
type issuanceWorld struct {
	*holderWorld
	Alice     *heldPerson
	AliceHome string
	BobHome   string
	Bob       *bobAtTerminal
	Verifier  *sdkVerifier
}

type bobAtTerminal struct {
	Keychain *memoryKeychain
	Prompts  int
	Shown    *strings.Builder
}

func newIssuanceWorld(t *testing.T, ctx context.Context) *issuanceWorld {
	t.Helper()
	hw := newHolderWorld(t, ctx)
	w := &issuanceWorld{holderWorld: hw, AliceHome: os.Getenv("HOME"), BobHome: canonicalDir(t),
		Bob: &bobAtTerminal{Keychain: &memoryKeychain{}, Shown: &strings.Builder{}}}
	w.Alice = prepareHeldPerson(t, ctx, hw)
	if _, err := w.Alice.register(ctx, hw.Holder.issuePerson(t, w.Alice.Prepared.ID, w.Alice.Prepared.DIDKey)); err != nil {
		t.Fatalf("Alice registers: %v", err)
	}
	w.Verifier = &sdkVerifier{t: t, Key: newKey(t)}
	hw.Holder.trustVerifier(testVerifierOrigin, didOf(w.Verifier.Key))
	hw.Holder.serve(t)
	return w
}

// at runs the rest of the test on one person's machine.
func (w *issuanceWorld) at(t *testing.T, home string) {
	t.Helper()
	t.Setenv("HOME", home)
}

func (w *issuanceWorld) invite(t *testing.T, ctx context.Context, policy string) idInviteOutput {
	t.Helper()
	w.at(t, w.AliceHome)
	out, err := executeIDInvite(ctx, w.Alice.selection(), idInviteRequest{
		Address: "Bob@Example.com", Domain: w.Domain, Issuer: w.Holder.Origin, Policy: policy,
	}, w.Stack.TXTResolver())
	if err != nil {
		t.Fatalf("Alice invites: %v", err)
	}
	return out
}

func (w *issuanceWorld) enroll(t *testing.T, ctx context.Context, invitation, human string) (idEnrollOutput, error) {
	t.Helper()
	return w.enrollAt(t, ctx, invitation, human, w.Stack.RegistryURL, w.Stack.TXTResolver())
}

// enrollAt is enroll naming the registry and reading DNS through resolver.
func (w *issuanceWorld) enrollAt(t *testing.T, ctx context.Context, invitation, human, registry string, resolver awid.TXTResolver) (idEnrollOutput, error) {
	t.Helper()
	w.at(t, w.BobHome)
	bob := w.Bob
	return executeIDEnroll(ctx, idEnrollInput{
		ReadInvitation: func(string) (string, error) { return invitation, nil },
		Human:          human,
		Person: &personSelection{Keychain: bob.Keychain,
			Prompt:   func(string) ([]byte, error) { bob.Prompts++; return []byte(personPassphrase), nil },
			Terminal: func() error { return nil }, Show: bob.Shown},
		Registry: registry,
		Resolver: resolver,
		Verifier: w.Verifier,
	})
}

// Alice authorises once; Bob verifies the invited mailbox through the
// verifier the issuer trusts and proves his own key; the holder signs and
// Bob registers with his key. Alice is asked nothing more, and running
// enroll again changes nothing.
func TestEnrollByVerifiedEmailRegistersBobWithHisKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIssuanceWorld(t, ctx)
	invited := w.invite(t, ctx, "verified-email")
	if invited.Recipient != "bob@example.com" || invited.Verifier != testVerifierOrigin || invited.Policy != idPolicyVerifiedEmail {
		t.Fatalf("the invitation is %+v", invited.idInvitation)
	}
	alicePrompts := w.Alice.Prompts

	out, err := w.enroll(t, ctx, invited.Invitation, "")
	if err != nil {
		t.Fatalf("Bob enrolls: %v", err)
	}
	if out.Status != "registered" || out.Domain != w.Domain || out.InvitationID != invited.InvitationID || out.RegisteredAt == "" {
		t.Fatalf("enroll answered %+v", out)
	}
	if got := registeredKeyAt(t, ctx, w.holderWorld, out.ID); got != out.DIDKey {
		t.Fatalf("the registry names key %q for Bob, want his own %q", got, out.DIDKey)
	}
	if w.Alice.Prompts != alicePrompts {
		t.Fatalf("Alice was asked to sign again after the invitation")
	}
	if w.Verifier.Given != 1 {
		t.Fatalf("the verifier gave %d statements", w.Verifier.Given)
	}
	record, err := awconfig.LoadHumanRecord(w.Domain, out.ID)
	if err != nil {
		t.Fatal(err)
	}
	if record == nil || record.State != awconfig.HumanRegistered || record.DIDKey != out.DIDKey {
		t.Fatalf("Bob's record is %+v", record)
	}

	again, err := w.enroll(t, ctx, invited.Invitation, out.ID)
	if err != nil || again.Status != "registered" || again.RequestID != out.RequestID {
		t.Fatalf("enroll again: %+v, %v", again, err)
	}
	if w.Verifier.Given != 1 {
		t.Fatalf("enrolling again asked the verifier again")
	}
}

// With the holder's signer unavailable, Bob's verified request stays
// pending; once it is back, the same request and statement complete while
// the invitation is valid.
func TestEnrollResumesTheSameRequestWhenTheSignerReturns(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIssuanceWorld(t, ctx)
	invited := w.invite(t, ctx, "verified-email")
	w.Holder.stop(t)

	pending, err := w.enroll(t, ctx, invited.Invitation, "")
	if err != nil {
		t.Fatalf("Bob enrolls while the signer is away: %v", err)
	}
	if pending.Status != "pending" || pending.WaitingFor != "issuer" {
		t.Fatalf("enroll answered %+v", pending)
	}
	if got := registeredKeyAt(t, ctx, w.holderWorld, pending.ID); got != "" {
		t.Fatalf("Bob is registered with %q while the signer is away", got)
	}

	w.Holder.serve(t)
	out, err := w.enroll(t, ctx, invited.Invitation, pending.ID)
	if err != nil {
		t.Fatalf("Bob enrolls again: %v", err)
	}
	if out.Status != "registered" || out.RequestID != pending.RequestID || out.DIDKey != pending.DIDKey {
		t.Fatalf("the resumed enroll answered %+v, after %+v", out, pending)
	}
	if w.Verifier.Given != 1 {
		t.Fatalf("the verifier gave %d statements; the kept one is reused", w.Verifier.Given)
	}
	if got := registeredKeyAt(t, ctx, w.holderWorld, out.ID); got != out.DIDKey {
		t.Fatalf("the registry names key %q for Bob, want %q", got, out.DIDKey)
	}
}

// A statement for another request, or one signed by a key the issuer does
// not trust for the verifier, is refused; nothing is issued, and the refused
// statement is not kept for the next run.
func TestEnrollRefusesEvidenceFromAnotherRequestOrAnUntrustedVerifier(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIssuanceWorld(t, ctx)
	first := w.invite(t, ctx, "verified-email")
	second := w.invite(t, ctx, "verified-email")

	w.Verifier.Down = true
	held, err := w.enroll(t, ctx, first.Invitation, "")
	if refusalCode(err) != "mailbox_verifier_unavailable" {
		t.Fatalf("enroll with the verifier away: %+v, %v", held, err)
	}
	w.Verifier.Down = false
	records, err := awconfig.HumanRecords(w.Domain)
	if err != nil || len(records) != 1 {
		t.Fatalf("Bob's prepared people: %v, %v", records, err)
	}
	bob := records[0].StableID
	dir, err := awconfig.HumanRecordDir(w.Domain, bob)
	if err != nil {
		t.Fatal(err)
	}
	requests := awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(dir)}
	retained, err := requests.ForInvitation(first.InvitationID)
	if err != nil || retained == nil {
		t.Fatalf("the first invitation's request: %v, %v", retained, err)
	}

	w.Verifier.Request = []byte(retained.Request)
	_, err = w.enroll(t, ctx, second.Invitation, bob)
	if refusalCode(err) != "mailbox_request_binding_mismatch" {
		t.Fatalf("a statement for another request: %v", err)
	}
	w.Verifier.Request = nil
	outgoing, err := requests.ForInvitation(second.InvitationID)
	if err != nil || outgoing == nil {
		t.Fatalf("the second invitation's request: %v, %v", outgoing, err)
	}
	if _, err := os.Stat(statementPath(requests, outgoing.RequestID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the refused statement was kept: %v", err)
	}

	trusted := w.Verifier.Key
	w.Verifier.Key = newKey(t)
	_, err = w.enroll(t, ctx, second.Invitation, bob)
	if refusalCode(err) != "mailbox_invalid_signature" {
		t.Fatalf("a statement signed by an untrusted key: %v", err)
	}
	if got := registeredKeyAt(t, ctx, w.holderWorld, bob); got != "" {
		t.Fatalf("Bob is registered with %q on refused evidence", got)
	}

	w.Verifier.Key = trusted
	out, err := w.enroll(t, ctx, second.Invitation, bob)
	if err != nil || out.Status != "registered" || out.RequestID != outgoing.RequestID {
		t.Fatalf("enroll with the trusted verifier's statement for this request: %+v, %v", out, err)
	}
}

// Under independent comparison Bob's request waits for Alice; she sees its
// key's fingerprint, refusing to confirm signs nothing, and confirming
// issues that exact request, which Bob then registers.
func TestEnrollByComparisonWaitsForTheInvitersApproval(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIssuanceWorld(t, ctx)
	invited := w.invite(t, ctx, "independent-comparison")

	pending, err := w.enroll(t, ctx, invited.Invitation, "")
	if err != nil {
		t.Fatalf("Bob enrolls: %v", err)
	}
	if pending.Status != "pending" || pending.WaitingFor != "inviter_comparison" {
		t.Fatalf("enroll answered %+v", pending)
	}
	if w.Verifier.Given != 0 {
		t.Fatalf("the comparison path asked the verifier")
	}

	w.at(t, w.AliceHome)
	shown, err := executeIDInviteShow(ctx, w.Alice.selection(), w.Holder.Origin, invited.InvitationID, w.Stack.TXTResolver())
	if err != nil {
		t.Fatalf("Alice shows the invitation: %v", err)
	}
	if shown.State != "pending" || shown.Fingerprint != pending.Fingerprint || shown.Request == nil || shown.Request.RequestID != pending.RequestID {
		t.Fatalf("Alice sees %+v; Bob's request is %+v", shown, pending)
	}
	declining := w.Alice.selection()
	declining.Confirm = func(string) (bool, error) { return false, nil }
	if _, err := executeIDInviteApprove(ctx, declining, w.Holder.Origin, invited.InvitationID, w.Stack.TXTResolver()); refusalCode(err) != "human_approval_required" {
		t.Fatalf("Alice declines: %v", err)
	}
	approved, err := executeIDInviteApprove(ctx, w.Alice.selection(), w.Holder.Origin, invited.InvitationID, w.Stack.TXTResolver())
	if err != nil || approved.State != "issued" {
		t.Fatalf("Alice approves: %+v, %v", approved, err)
	}

	out, err := w.enroll(t, ctx, invited.Invitation, pending.ID)
	if err != nil || out.Status != "registered" || out.RequestID != pending.RequestID {
		t.Fatalf("Bob enrolls after the approval: %+v, %v", out, err)
	}
	if got := registeredKeyAt(t, ctx, w.holderWorld, out.ID); got != out.DIDKey {
		t.Fatalf("the registry names key %q for Bob, want %q", got, out.DIDKey)
	}
}

// An enrolment whose import stopped before Bob's registration finished is
// not reported registered; running enroll again finishes the registration
// from the kept response.
func TestEnrollFinishesAnInterruptedRegistration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIssuanceWorld(t, ctx)
	invited := w.invite(t, ctx, "verified-email")
	first, err := w.enroll(t, ctx, invited.Invitation, "")
	if err != nil || first.Status != "registered" {
		t.Fatalf("Bob enrolls: %+v, %v", first, err)
	}
	// Bob's local state as a stop after the import, before the
	// registration's receipt was recorded, leaves it.
	dir, err := awconfig.HumanRecordDir(w.Domain, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	requests := awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(dir)}
	outgoing, err := requests.Request(first.RequestID)
	if err != nil || outgoing == nil {
		t.Fatalf("Bob's request: %v, %v", outgoing, err)
	}
	outgoing.Registration, outgoing.RegisteredAt = "pending", ""
	if err := requests.Put(outgoing); err != nil {
		t.Fatal(err)
	}
	record, err := awconfig.LoadHumanRecord(w.Domain, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	record.State, record.RegisteredAt = awconfig.HumanPrepared, ""
	if err := awconfig.SaveHumanRecord(record); err != nil {
		t.Fatal(err)
	}

	out, err := w.enroll(t, ctx, invited.Invitation, first.ID)
	if err != nil || out.Status != "registered" || out.RequestID != first.RequestID {
		t.Fatalf("enroll after the stop: %+v, %v", out, err)
	}
	record, err = awconfig.LoadHumanRecord(w.Domain, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if record.State != awconfig.HumanRegistered {
		t.Fatalf("enroll answered registered with Bob's record %q", record.State)
	}
}

// Enrolling again after registration answers registered only after a
// current read at Bob's pinned registry finds his exact ID, key and issued
// certificate current, not from the recorded registration alone.
func TestEnrollAgainReportsRegisteredOnlyWhileBobsIDIsCurrent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIssuanceWorld(t, ctx)
	invited := w.invite(t, ctx, "verified-email")
	out, err := w.enroll(t, ctx, invited.Invitation, "")
	if err != nil || out.Status != "registered" {
		t.Fatalf("Bob enrolls: %+v, %v", out, err)
	}

	again, err := w.enroll(t, ctx, invited.Invitation, out.ID)
	if err != nil || again.Status != "registered" || again.RegisteredAt != out.RegisteredAt {
		t.Fatalf("an unchanged completed retry: %+v, %v", again, err)
	}
	if again, err := w.enrollAt(t, ctx, invited.Invitation, out.ID, w.Stack.RegistryURL, failingTXTResolver{}); err == nil {
		t.Fatalf("answered %+v without current evidence", again)
	}
	if again, err := w.enrollAt(t, ctx, invited.Invitation, out.ID, "https://registry.other.example", w.Stack.TXTResolver()); err == nil {
		t.Fatalf("answered %+v for another registry than the pin", again)
	}
	revokeOwnID(t, ctx, w.holderWorld, out.ID, w.Bob.Keychain)
	if again, err := w.enroll(t, ctx, invited.Invitation, out.ID); err == nil {
		t.Fatalf("answered %+v for a revoked ID", again)
	}
}
