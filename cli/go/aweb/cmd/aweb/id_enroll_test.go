package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/registrysel"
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

// sdkVerifier is a verifier that signs whatever it is asked to with Key,
// without mailing anything: the issuer must refuse its statement when it is
// for another request (Request) or signed by a key it does not trust. It
// counts the statements it gave.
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
	command := keyHolderPython(v.t, "-I", "-c", sdkStatement)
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

// issuanceWorld is Acme's holder-signed domain, founded by Alice from her
// machine, where the keys of its teams are, and Bob on his.
type issuanceWorld struct {
	*holderWorld
	Founding  *heldFounding
	Alice     *heldPerson
	AliceHome string
	BobHome   string
	Bob       *bobAtTerminal
	// Mailbox is the verifier the holder trusts, mailing Bob's codes to his
	// inbox; Forged replaces it in a world that trusts an sdkVerifier.
	Mailbox *selfHostedVerifier
	Forged  *sdkVerifier
}

type bobAtTerminal struct {
	Keychain *memoryKeychain
	Prompts  int
	Shown    *strings.Builder
	// Typed are codes Bob types before the one in his inbox; BeforeCode
	// runs each time he is asked for a code.
	Typed      []string
	BeforeCode func()
	Asked      int
	// Passphrase, when set, is what Bob types instead of his own.
	Passphrase string
	// Name, when set, is the address name Bob asks for with --name.
	Name string
	// OnWaiting runs once, when he is told that he waits for the computer of
	// the person who invited him.
	OnWaiting func()
}

// Write is his terminal: what he is shown.
func (b *bobAtTerminal) Write(shown []byte) (int, error) {
	n, err := b.Shown.Write(shown)
	if run := b.OnWaiting; run != nil && strings.HasPrefix(string(shown), "Waiting for the computer") {
		b.OnWaiting = nil
		run()
	}
	return n, err
}

func newIssuanceWorld(t *testing.T, ctx context.Context) *issuanceWorld {
	t.Helper()
	return verifyingMailboxes(t, newPeopleWorld(t, ctx, false))
}

// verifyingMailboxes has w's holder trust a verifier of its own, and serve.
func verifyingMailboxes(t *testing.T, w *issuanceWorld) *issuanceWorld {
	t.Helper()
	w.Mailbox = newMailboxVerifier(t)
	w.Mailbox.serve(t)
	w.Holder.trustVerifier(w.Mailbox.BaseURL, w.Mailbox.DIDKey)
	w.Holder.serve(t)
	return w
}

// newFrontedIssuanceWorld is newIssuanceWorld with the verifier behind a
// reverse proxy, at the front's base URL.
func newFrontedIssuanceWorld(t *testing.T, ctx context.Context) *issuanceWorld {
	t.Helper()
	w := newPeopleWorld(t, ctx, false)
	w.Mailbox = newMailboxVerifier(t)
	w.Mailbox.behindFront(t)
	w.Mailbox.serve(t)
	w.Holder.trustVerifier(w.Mailbox.BaseURL, w.Mailbox.DIDKey)
	w.Holder.serve(t)
	return w
}

// newForgedIssuanceWorld is newIssuanceWorld whose holder trusts an
// sdkVerifier at testVerifierOrigin instead.
func newForgedIssuanceWorld(t *testing.T, ctx context.Context) *issuanceWorld {
	t.Helper()
	w := newPeopleWorld(t, ctx, false)
	w.Forged = &sdkVerifier{t: t, Key: newKey(t)}
	w.Holder.trustVerifier(testVerifierOrigin, didOf(w.Forged.Key))
	w.Holder.serve(t)
	return w
}

func newPeopleWorld(t *testing.T, ctx context.Context, served bool) *issuanceWorld {
	t.Helper()
	// Alice founds the organisation from her machine, its key with the
	// holder; the holder stops until the world's verifier is pinned.
	founded := newHeldFounding(t, ctx, served)
	hw := founded.holderWorld
	hw.Holder.stop(t)
	w := &issuanceWorld{holderWorld: hw, AliceHome: os.Getenv("HOME"), BobHome: canonicalDir(t), Founding: founded,
		Bob: &bobAtTerminal{Keychain: &memoryKeychain{}, Shown: &strings.Builder{}}}
	w.Alice = &heldPerson{World: hw, Prepared: idHumanInitOutput{ID: founded.Created.FounderID, DIDKey: founded.Created.FounderKey}, Keychain: &memoryKeychain{}, Shown: &strings.Builder{}}
	return w
}

// addressHolder is the ID that holds domain/name at the registry, or "".
func (w *issuanceWorld) addressHolder(t *testing.T, ctx context.Context, id, name string) string {
	t.Helper()
	client, err := registrysel.Client(w.Stack.TXTResolver(), w.Stack.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	addresses, err := client.ListDIDAddressesAt(ctx, w.Stack.RegistryURL, id)
	if err != nil {
		t.Fatalf("read the addresses of %s: %v", id, err)
	}
	for _, address := range addresses {
		if address.Domain == w.Domain && address.Name == name {
			return address.DIDAW
		}
	}
	return ""
}

// mailed is how many codes reached Bob's inbox.
func (w *issuanceWorld) mailed() int {
	if w.Mailbox == nil {
		return 0
	}
	return len(w.Mailbox.Inbox.to("bob@example.com"))
}

// at runs the rest of the test on one person's machine.
func (w *issuanceWorld) at(t *testing.T, home string) {
	t.Helper()
	t.Setenv("HOME", home)
}

func (w *issuanceWorld) invite(t *testing.T, ctx context.Context, policy string) idInviteOutput {
	t.Helper()
	out, err := w.inviteAs(t, ctx, w.AliceHome, w.Alice, "bob", policy)
	if err != nil {
		t.Fatalf("Alice invites: %v", err)
	}
	return out
}

// inviteAs is inviter, on their machine home, inviting Bob's mailbox to name.
func (w *issuanceWorld) inviteAs(t *testing.T, ctx context.Context, home string, inviter *heldPerson, name, policy string) (idInviteOutput, error) {
	t.Helper()
	w.at(t, home)
	return executeIDInvite(ctx, inviter.selection(), idInviteRequest{
		Address: "Bob@Example.com", Name: name, Domain: w.Domain, Issuer: w.Holder.Origin, Policy: policy,
	}, w.Stack.TXTResolver())
}

func (w *issuanceWorld) enroll(t *testing.T, ctx context.Context, invitation, human string) (idEnrollOutput, error) {
	t.Helper()
	return w.enrollAt(t, ctx, invitation, human, w.Stack.RegistryURL, w.Stack.TXTResolver())
}

// enrollNamed is enroll asking for another address name.
func (w *issuanceWorld) enrollNamed(t *testing.T, ctx context.Context, invitation, human, name string) (idEnrollOutput, error) {
	t.Helper()
	w.Bob.Name = name
	defer func() { w.Bob.Name = "" }()
	return w.enroll(t, ctx, invitation, human)
}

// enrollAt is enroll naming the registry and reading DNS through resolver.
func (w *issuanceWorld) enrollAt(t *testing.T, ctx context.Context, invitation, human, registry string, resolver awid.TXTResolver) (idEnrollOutput, error) {
	t.Helper()
	w.at(t, w.BobHome)
	bob := w.Bob
	var verifier mailboxVerifier
	if w.Forged != nil {
		verifier = w.Forged
	}
	return executeIDEnroll(ctx, idEnrollInput{
		ReadInvitation: func(string) (string, error) { return invitation, nil },
		Human:          human,
		Name:           bob.Name,
		Person: &personSelection{Keychain: bob.Keychain,
			Prompt: func(string) ([]byte, error) {
				bob.Prompts++
				if bob.Passphrase != "" {
					return []byte(bob.Passphrase), nil
				}
				return []byte(personPassphrase), nil
			},
			Terminal: func() error { return nil }, Show: bob},
		Registry: registry,
		Resolver: resolver,
		ReadCode: func(string) (string, error) {
			bob.Asked++
			if bob.BeforeCode != nil {
				bob.BeforeCode()
			}
			if len(bob.Typed) > 0 {
				typed := bob.Typed[0]
				bob.Typed = bob.Typed[1:]
				return typed, nil
			}
			return w.Mailbox.Inbox.code(t, "bob@example.com"), nil
		},
		Verifier: verifier,
	})
}

// Alice authorises once; Bob verifies the invited mailbox through the
// verifier the issuer trusts and proves his own key; the holder signs and
// Bob registers with his key. The holder then registers the address Alice
// named for him. Alice is asked nothing more, and running enroll again
// changes nothing.
func TestEnrollByVerifiedEmailRegistersBobWithHisKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIssuanceWorld(t, ctx)
	invited := w.invite(t, ctx, "verified-email")
	if invited.Recipient != "bob@example.com" || invited.Name != "bob" || invited.Verifier != w.Mailbox.BaseURL || invited.Policy != idPolicyVerifiedEmail {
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
	if out.Address != w.Domain+"/bob" || w.addressHolder(t, ctx, out.ID, "bob") != out.ID {
		t.Fatalf("enroll answered the address %q; the registry names %q as its holder, want Bob %s", out.Address, w.addressHolder(t, ctx, out.ID, "bob"), out.ID)
	}
	if w.Alice.Prompts != alicePrompts {
		t.Fatalf("Alice was asked to sign again after the invitation")
	}
	if w.mailed() != 1 || w.Bob.Asked != 1 {
		t.Fatalf("the verifier mailed %d codes and Bob was asked %d times", w.mailed(), w.Bob.Asked)
	}
	record, err := awconfig.LoadHumanRecord(w.Domain, out.ID)
	if err != nil {
		t.Fatal(err)
	}
	if record == nil || record.State != awconfig.HumanRegistered || record.DIDKey != out.DIDKey {
		t.Fatalf("Bob's record is %+v", record)
	}

	again, err := w.enroll(t, ctx, invited.Invitation, out.ID)
	if err != nil || again.Status != "registered" || again.RequestID != out.RequestID || again.Address != out.Address {
		t.Fatalf("enroll again: %+v, %v", again, err)
	}
	if w.mailed() != 1 || w.Bob.Asked != 1 {
		t.Fatalf("enrolling again asked the verifier again")
	}
	w.at(t, w.AliceHome)
	shown, err := executeIDInviteShow(ctx, w.Alice.selection(), w.Holder.Origin, invited.InvitationID, w.Stack.TXTResolver())
	if err != nil || shown.State != "issued" || shown.Address != out.Address {
		t.Fatalf("Alice sees %+v, %v", shown, err)
	}
}

// Only a member of the team that holds issuing invites. Dave is a person of
// the domain: in no team, and then in main, which does not hold issuing, his
// client refuses before sending, for he holds no certificate of the issuing
// team. Once Alice applies a record that gives main people.issue, he invites.
func TestOnlyTheIssuingTeamInvites(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIssuanceWorld(t, ctx)
	resolver := w.Stack.TXTResolver()
	// Dave is issued as any person is: Alice invites him, and he enrols on
	// the other machine.
	invitation, err := w.inviteAs(t, ctx, w.AliceHome, w.Alice, "dave", "verified-email")
	if err != nil {
		t.Fatalf("Alice invites Dave: %v", err)
	}
	enrolled, err := w.enroll(t, ctx, invitation.Invitation, "")
	if err != nil || enrolled.Address != w.Domain+"/dave" {
		t.Fatalf("Dave enrols: %+v, %v", enrolled, err)
	}
	daveHome := w.BobHome
	dave := &heldPerson{World: w.holderWorld, Prepared: idHumanInitOutput{ID: enrolled.ID, DIDKey: enrolled.DIDKey}, Keychain: w.Bob.Keychain, Shown: &strings.Builder{}}
	if _, err := w.inviteAs(t, ctx, daveHome, dave, "bob", "independent-comparison"); refusalCode(err) != noTeamMembership {
		t.Fatalf("Dave, in no team, invites: %v", err)
	}

	// Alice admits him to main with the team key on her machine, and he
	// installs the certificate on his: what a team invitation and its join
	// do, without their read of the person's registry from DNS.
	w.at(t, w.AliceHome)
	main := awid.BuildTeamID(w.Domain, orgcreate.MainTeam)
	home := w.Founding.Created.KeysDirectory
	authority, err := orgcreate.OpenFounderTeamAuthority(home, main)
	if err != nil {
		t.Fatalf("open the key of main: %v", err)
	}
	issuer := teamMembershipIssuer{TeamID: main, Key: authority.Key, Registry: w.Founding.Client, RegistryURL: w.Stack.RegistryURL}
	admitted, err := issuer.issue(ctx, awid.TeamCertificateFields{MemberDIDKey: enrolled.DIDKey, MemberDIDAW: enrolled.ID, MemberAddress: enrolled.Address, Alias: "dave", IdentityScope: awid.IdentityModeGlobal})
	authority.Close()
	if err != nil {
		t.Fatalf("Alice admits Dave to main: %v", err)
	}
	w.at(t, daveHome)
	if _, err := executePersonInstallCert(ctx, dave.selection(), w.Domain, orgcreate.MainTeam, admitted.CertificateID, w.Stack.RegistryURL, false, resolver); err != nil {
		t.Fatalf("Dave installs his certificate of main: %v", err)
	}
	if _, err := w.inviteAs(t, ctx, daveHome, dave, "bob", "independent-comparison"); refusalCode(err) != noTeamMembership {
		t.Fatalf("Dave, in a team that does not hold issuing, invites: %v", err)
	}
	if _, err := w.inviteAs(t, ctx, w.AliceHome, w.Alice, "bob", "independent-comparison"); err != nil {
		t.Fatalf("Alice, in the admin team, invites: %v", err)
	}

	// Alice applies a record that gives main issuing: the holder signs it.
	changed := orgcreate.InitialOrganisationRecord(w.Domain, w.Stack.RegistryURL, true)
	changed["teams"].([]any)[1].(map[string]any)["operations"] = []any{issuePeople}
	if err := orgcreate.Apply(ctx, home, w.Domain, w.Founding.Client, changed, nil); err != nil {
		t.Fatalf("Alice applies the record: %v", err)
	}
	invited, err := w.inviteAs(t, ctx, daveHome, dave, "bob", "independent-comparison")
	if err != nil || invited.Name != "bob" {
		t.Fatalf("Dave, in the team that holds issuing, invites: %+v, %v", invited, err)
	}
}

// A name someone holds is refused when Alice invites, before anything is
// signed. A name taken between the invitation and the signing refuses the
// signing, and Bob completes with another free name he asks for.
func TestANameSomeoneHoldsIsRefusedAndBobChoosesAnother(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIssuanceWorld(t, ctx)
	if _, err := w.inviteAs(t, ctx, w.AliceHome, w.Alice, "Bob Smith", "verified-email"); refusalCode(err) != "name_invalid" {
		t.Fatalf("Alice invites to a name outside the profile: %v", err)
	}
	if _, err := w.inviteAs(t, ctx, w.AliceHome, w.Alice, "", "verified-email"); refusalCode(err) != "error" {
		t.Fatalf("Alice invites without a name: %v", err)
	}
	first := w.invite(t, ctx, "verified-email")
	// A second invitation to the same free name is made before either is used.
	second := w.invite(t, ctx, "verified-email")
	out, err := w.enroll(t, ctx, first.Invitation, "")
	if err != nil || out.Address != w.Domain+"/bob" {
		t.Fatalf("Bob enrolls: %+v, %v", out, err)
	}
	if _, err := w.inviteAs(t, ctx, w.AliceHome, w.Alice, "bob", "verified-email"); refusalCode(err) != "name_taken" {
		t.Fatalf("Alice invites to the name Bob holds: %v", err)
	}

	// Carol, on another machine, enrols with the second invitation: the name
	// was taken since, so nothing is signed until she asks for another.
	w.BobHome, w.Bob = canonicalDir(t), &bobAtTerminal{Keychain: &memoryKeychain{}, Shown: &strings.Builder{}}
	if _, err := w.enroll(t, ctx, second.Invitation, ""); refusalCode(err) != "name_taken" {
		t.Fatalf("Carol enrols to the name Bob holds: %v", err)
	}
	w.at(t, w.BobHome)
	records, err := awconfig.HumanRecords(w.Domain)
	if err != nil || len(records) != 1 {
		t.Fatalf("Carol's prepared people: %v, %v", records, err)
	}
	carol := records[0].StableID
	if got := registeredKeyAt(t, ctx, w.holderWorld, carol); got != "" {
		t.Fatalf("Carol is registered with %q under a name she cannot hold", got)
	}
	named, err := w.enrollNamed(t, ctx, second.Invitation, carol, "carol")
	if err != nil || named.Status != "registered" || named.Address != w.Domain+"/carol" {
		t.Fatalf("Carol enrols as carol: %+v, %v", named, err)
	}
	if w.addressHolder(t, ctx, named.ID, "carol") != named.ID || w.addressHolder(t, ctx, out.ID, "bob") != out.ID {
		t.Fatalf("the registry does not name Carol and Bob as the holders of their addresses")
	}
}

// newSigningIssuanceWorld is newIssuanceWorld with the holder behind a
// signingFront, as an issuer whose worker signs after its route answers.
func newSigningIssuanceWorld(t *testing.T, ctx context.Context) (*issuanceWorld, *signingFront) {
	t.Helper()
	w := newPeopleWorld(t, ctx, false)
	w.Mailbox = newMailboxVerifier(t)
	w.Mailbox.serve(t)
	w.Holder.trustVerifier(w.Mailbox.BaseURL, w.Mailbox.DIDKey)
	front := w.Holder.behindSigningFront(t)
	w.Holder.serve(t)
	return w, front
}

// An issuer whose worker has not signed yet answers 503 `issuer_pending`
// with Retry-After. Bob's client waits by itself, asking the same request
// again, tells him once, and registers him when the issuer has signed; the
// same for his address. It waits about a minute and no longer: an issuer
// still signing then leaves the request pending, said as that, and the
// next run resumes it. An issuer that says it cannot sign is not waited on.
func TestEnrollWaitsWhileTheIssuerSigns(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w, front := newSigningIssuanceWorld(t, ctx)
	waiting := "Waiting for " + w.Holder.Origin + " to sign.\n"
	pause := issuerSigningPause
	issuerSigningPause = 50 * time.Millisecond
	t.Cleanup(func() { issuerSigningPause = pause })

	// The issuer cannot sign, and says no time to come back: one ask.
	unavailable := w.invite(t, ctx, "verified-email")
	front.set(nil, true)
	_, err := w.enroll(t, ctx, unavailable.Invitation, "")
	var refused *refusal
	if !errors.As(err, &refused) || refused.code != "issuer_unavailable" || front.asked("/request") != 1 || strings.Contains(w.Bob.Shown.String(), waiting) {
		t.Fatalf("an issuer that cannot sign: %v, after %d asks\n%s", err, front.asked("/request"), w.Bob.Shown)
	}

	// The worker signs after two asks of each route.
	front.set(map[string]int{"/request": 2, "/address": 2}, false)
	w.Bob.Shown.Reset()
	out, err := w.enroll(t, ctx, unavailable.Invitation, "")
	if err != nil || out.Status != "registered" || out.Address != w.Domain+"/bob" || out.IssuerSigning {
		t.Fatalf("Bob enrolls while the issuer signs: %+v, %v", out, err)
	}
	if front.asked("/request") != 3 || front.asked("/address") != 3 {
		t.Fatalf("the issuer was asked %d and %d times, want 3 and 3", front.asked("/request"), front.asked("/address"))
	}
	if strings.Count(w.Bob.Shown.String(), waiting) != 1 {
		t.Fatalf("Bob was told he is waiting %d times, want once:\n%s", strings.Count(w.Bob.Shown.String(), waiting), w.Bob.Shown)
	}
	if signed := strings.Count(w.Bob.Shown.String(), "for your address under"); signed != 1 {
		t.Fatalf("Bob signed the address step %d times, want once:\n%s", signed, w.Bob.Shown)
	}
	if got := registeredKeyAt(t, ctx, w.holderWorld, out.ID); got != out.DIDKey {
		t.Fatalf("the registry names key %q for Bob, want %q", got, out.DIDKey)
	}

	// An issuer still signing when the wait ends leaves the request
	// pending; the next run resumes the same request.
	limit := issuerSigningLimit
	issuerSigningLimit = time.Second
	t.Cleanup(func() { issuerSigningLimit = limit })
	w.Bob = &bobAtTerminal{Keychain: &memoryKeychain{}, Shown: &strings.Builder{}}
	w.BobHome = canonicalDir(t)
	slow, err := w.inviteAs(t, ctx, w.AliceHome, w.Alice, "carol", "verified-email")
	if err != nil {
		t.Fatal(err)
	}
	front.set(map[string]int{"/request": 1 << 30}, false)
	pending, err := w.enroll(t, ctx, slow.Invitation, "")
	if err != nil || pending.Status != "pending" || pending.WaitingFor != "issuer" || !pending.IssuerSigning || front.asked("/request") < 2 {
		t.Fatalf("an issuer still signing after the wait: %+v, %v, after %d asks", pending, err, front.asked("/request"))
	}
	if said := formatIDEnroll(pending); !strings.Contains(said, "has not signed request "+pending.RequestID+" yet") || strings.Contains(said, "could not be reached") {
		t.Fatalf("what Bob is told:\n%s", said)
	}
	if got := registeredKeyAt(t, ctx, w.holderWorld, pending.ID); got != "" {
		t.Fatalf("the person is registered with %q while the issuer signs", got)
	}
	front.set(nil, false)
	resumed, err := w.enroll(t, ctx, slow.Invitation, pending.ID)
	if err != nil || resumed.Status != "registered" || resumed.RequestID != pending.RequestID {
		t.Fatalf("the resumed enroll: %+v, %v", resumed, err)
	}
}

// The wait for the issuer starts when it first answers that it has not
// signed: Bob takes longer than the whole wait to find his code, and the
// client still waits for the issuer and registers him.
func TestEnrollStartsItsWaitWhenTheIssuerSaysToWait(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w, front := newSigningIssuanceWorld(t, ctx)
	limit, pause := issuerSigningLimit, issuerSigningPause
	issuerSigningLimit, issuerSigningPause = 2*time.Second, 50*time.Millisecond
	t.Cleanup(func() { issuerSigningLimit, issuerSigningPause = limit, pause })
	invited := w.invite(t, ctx, "verified-email")
	front.set(map[string]int{"/request": 2}, false)
	w.Bob.BeforeCode = func() { time.Sleep(issuerSigningLimit + 100*time.Millisecond) }
	out, err := w.enroll(t, ctx, invited.Invitation, "")
	if err != nil || out.Status != "registered" || front.asked("/request") != 3 {
		t.Fatalf("Bob finds his code after the wait's length: %+v, %v, after %d asks", out, err, front.asked("/request"))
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
	if w.mailed() != 1 || w.Bob.Asked != 1 {
		t.Fatalf("the verifier mailed %d codes; the kept statement is reused", w.mailed())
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
	w := newForgedIssuanceWorld(t, ctx)
	first := w.invite(t, ctx, "verified-email")
	second := w.invite(t, ctx, "verified-email")

	w.Forged.Down = true
	held, err := w.enroll(t, ctx, first.Invitation, "")
	if refusalCode(err) != "mailbox_verifier_unavailable" {
		t.Fatalf("enroll with the verifier away: %+v, %v", held, err)
	}
	w.Forged.Down = false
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

	w.Forged.Request = []byte(retained.Request)
	_, err = w.enroll(t, ctx, second.Invitation, bob)
	if refusalCode(err) != "mailbox_request_binding_mismatch" {
		t.Fatalf("a statement for another request: %v", err)
	}
	w.Forged.Request = nil
	outgoing, err := requests.ForInvitation(second.InvitationID)
	if err != nil || outgoing == nil {
		t.Fatalf("the second invitation's request: %v, %v", outgoing, err)
	}
	if _, err := os.Stat(statementPath(requests, outgoing.RequestID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the refused statement was kept: %v", err)
	}

	trusted := w.Forged.Key
	w.Forged.Key = newKey(t)
	_, err = w.enroll(t, ctx, second.Invitation, bob)
	if refusalCode(err) != "mailbox_invalid_signature" {
		t.Fatalf("a statement signed by an untrusted key: %v", err)
	}
	if got := registeredKeyAt(t, ctx, w.holderWorld, bob); got != "" {
		t.Fatalf("Bob is registered with %q on refused evidence", got)
	}

	w.Forged.Key = trusted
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
	if w.mailed() != 0 {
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
	if err != nil || out.Status != "registered" || out.RequestID != pending.RequestID || out.Address != w.Domain+"/bob" {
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

// Bob's terminal accepts only a code of exactly the advertised length, so a
// mistyped one costs no try; a wrong code of that length is refused by the
// verifier, and Bob is asked again for the same challenge.
func TestEnrollAsksAgainForAMistypedOrWrongCode(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIssuanceWorld(t, ctx)
	invited := w.invite(t, ctx, "verified-email")
	w.Bob.Typed = []string{"12345", "１２３４５６７８９０１２", "0000000000000"}
	w.Bob.BeforeCode = func() {
		if w.Bob.Asked == 4 && len(w.Bob.Typed) == 0 {
			// The fourth answer is wrong but well formed: one more than
			// the real code, with its leading zeros kept.
			code := []byte(w.Mailbox.Inbox.code(t, "bob@example.com"))
			code[len(code)-1] = '0' + (code[len(code)-1]-'0'+1)%10
			w.Bob.Typed = []string{string(code)}
		}
	}

	out, err := w.enroll(t, ctx, invited.Invitation, "")
	if err != nil || out.Status != "registered" {
		t.Fatalf("Bob enrolls: %+v, %v", out, err)
	}
	if w.Bob.Asked != 5 || w.mailed() != 1 {
		t.Fatalf("Bob was asked %d times and mailed %d codes", w.Bob.Asked, w.mailed())
	}
	// Only the well-formed wrong code reached the verifier and cost a try.
	if got := strings.Count(w.Bob.Shown.String(), "That code is not the one the verifier mailed you."); got != 1 {
		t.Fatalf("the verifier refused %d codes, want the one wrong code: %q", got, w.Bob.Shown.String())
	}
}

// A verifier that cannot answer the completion leaves Bob's request and the
// challenge kept, without the code; once it is back, Bob types the code he
// was mailed for that same challenge and enrolls.
func TestEnrollKeepsTheChallengeWhenTheVerifierCannotComplete(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIssuanceWorld(t, ctx)
	invited := w.invite(t, ctx, "verified-email")
	w.Bob.BeforeCode = func() { w.Mailbox.stop(t) }

	_, err := w.enroll(t, ctx, invited.Invitation, "")
	if refusalCode(err) != "mailbox_verifier_unavailable" {
		t.Fatalf("enroll with the verifier gone after it mailed the code: %v", err)
	}
	kept := keptChallengeFile(t, w, invited.InvitationID)
	raw, err := os.ReadFile(kept)
	if err != nil {
		t.Fatalf("the challenge was not kept: %v", err)
	}
	if strings.Contains(string(raw), w.Mailbox.Inbox.code(t, "bob@example.com")) {
		t.Fatalf("the kept challenge holds the code: %s", raw)
	}

	w.Bob.BeforeCode = nil
	w.Mailbox.serve(t)
	out, err := w.enroll(t, ctx, invited.Invitation, "")
	if err != nil || out.Status != "registered" {
		t.Fatalf("Bob enrolls once the verifier is back: %+v, %v", out, err)
	}
	if w.mailed() != 1 || w.Bob.Asked != 2 {
		t.Fatalf("the verifier mailed %d codes and Bob was asked %d times", w.mailed(), w.Bob.Asked)
	}
	if _, err := os.Stat(kept); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the completed challenge is still kept: %v", err)
	}
}

// Behind an operator's front, a stopped verifier answers with the front's
// gateway error, not the verifier's own: that is the same outage as a
// verifier that cannot be reached. Starting keeps nothing; completing keeps
// the challenge, and once the verifier is back the code it mailed completes.
func TestEnrollTreatsAFrontsGatewayErrorAsTheVerifierUnavailable(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFrontedIssuanceWorld(t, ctx)
	invited := w.invite(t, ctx, "verified-email")

	w.Mailbox.stop(t)
	_, err := w.enroll(t, ctx, invited.Invitation, "")
	if refusalCode(err) != "mailbox_verifier_unavailable" {
		t.Fatalf("enroll with the verifier stopped behind its front: %v", err)
	}
	if _, err := os.Stat(keptChallengeFile(t, w, invited.InvitationID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a challenge was kept though none started: %v", err)
	}

	w.Mailbox.serve(t)
	w.Bob.BeforeCode = func() { w.Mailbox.stop(t) }
	_, err = w.enroll(t, ctx, invited.Invitation, "")
	if refusalCode(err) != "mailbox_verifier_unavailable" {
		t.Fatalf("enroll with the verifier stopped after it mailed the code: %v", err)
	}
	if _, err := os.Stat(keptChallengeFile(t, w, invited.InvitationID)); err != nil {
		t.Fatalf("the challenge was not kept: %v", err)
	}

	w.Bob.BeforeCode = nil
	w.Mailbox.serve(t)
	out, err := w.enroll(t, ctx, invited.Invitation, "")
	if err != nil || out.Status != "registered" {
		t.Fatalf("Bob enrolls once the verifier is back: %+v, %v", out, err)
	}
	if w.mailed() != 1 || w.Bob.Asked != 2 {
		t.Fatalf("the verifier mailed %d codes and Bob was asked %d times", w.mailed(), w.Bob.Asked)
	}
}

// Only an answer that is not the verifier's is uncertain: no answer, its own
// 503, or a front's 502 or 504. Every other status is the verifier's answer.
func TestOnlyAnAnswerThatIsNotTheVerifiersIsUncertain(t *testing.T) {
	for status, want := range map[int]bool{
		http.StatusOK: false, http.StatusAccepted: false, http.StatusBadRequest: false,
		http.StatusUnauthorized: false, http.StatusNotFound: false, http.StatusConflict: false,
		http.StatusGone: false, http.StatusTooManyRequests: false, http.StatusInternalServerError: false,
		http.StatusBadGateway: true, http.StatusServiceUnavailable: true, http.StatusGatewayTimeout: true,
	} {
		if got := uncertain(verifierAnswer{status: status}, nil); got != want {
			t.Errorf("HTTP %d: uncertain = %v, want %v", status, got, want)
		}
	}
	if !uncertain(verifierAnswer{}, &verifierUnreachable{err: errors.New("connection refused")}) {
		t.Errorf("an unreachable verifier is not uncertain")
	}
	if uncertain(verifierAnswer{}, errors.New("signer refused")) {
		t.Errorf("Bob's own failure is uncertain")
	}
}

// A verifier that no longer keeps Bob's challenge answers challenge_unknown;
// Bob's client starts a new challenge for the same request, and the new code
// completes it.
func TestEnrollStartsANewChallengeWhenTheVerifierForgotTheOld(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIssuanceWorld(t, ctx)
	invited := w.invite(t, ctx, "verified-email")
	w.Bob.BeforeCode = func() { w.Mailbox.stop(t) }
	if _, err := w.enroll(t, ctx, invited.Invitation, ""); refusalCode(err) != "mailbox_verifier_unavailable" {
		t.Fatalf("enroll with the verifier gone: %v", err)
	}
	old := w.Mailbox.Inbox.code(t, "bob@example.com")

	w.Mailbox.forget(t)
	w.Mailbox.serve(t)
	w.Bob.BeforeCode = nil
	w.Bob.Typed = []string{old}
	out, err := w.enroll(t, ctx, invited.Invitation, "")
	if err != nil || out.Status != "registered" {
		t.Fatalf("Bob enrolls after the verifier forgot the challenge: %+v, %v", out, err)
	}
	if w.mailed() != 2 || w.Bob.Asked != 3 {
		t.Fatalf("the verifier mailed %d codes and Bob was asked %d times", w.mailed(), w.Bob.Asked)
	}
}

func keptChallengeFile(t *testing.T, w *issuanceWorld, invitationID string) string {
	t.Helper()
	records, err := awconfig.HumanRecords(w.Domain)
	if err != nil || len(records) != 1 {
		t.Fatalf("Bob's prepared people: %v, %v", records, err)
	}
	dir, err := awconfig.HumanRecordDir(w.Domain, records[0].StableID)
	if err != nil {
		t.Fatal(err)
	}
	requests := awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(dir)}
	outgoing, err := requests.ForInvitation(invitationID)
	if err != nil || outgoing == nil {
		t.Fatalf("the invitation's request: %v, %v", outgoing, err)
	}
	return filepath.Join(requests.Dir, outgoing.RequestID+".mailbox-challenge")
}

// A verifier that cannot answer a completion is asked again with the same
// code, a bounded number of times, before the run gives up: one restart of
// the verifier costs Bob nothing.
func TestEnrollRetriesTheSameCodeWhileTheVerifierRestarts(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	delays := mailboxRetryDelays
	mailboxRetryDelays = []time.Duration{time.Second, 5 * time.Second, 10 * time.Second, 20 * time.Second}
	t.Cleanup(func() { mailboxRetryDelays = delays })
	w := newIssuanceWorld(t, ctx)
	invited := w.invite(t, ctx, "verified-email")
	w.Bob.BeforeCode = func() {
		w.Mailbox.stop(t)
		w.Mailbox.launch(t)
	}

	out, err := w.enroll(t, ctx, invited.Invitation, "")
	if err != nil || out.Status != "registered" {
		t.Fatalf("Bob enrolls across the verifier's restart: %+v, %v", out, err)
	}
	if w.mailed() != 1 || w.Bob.Asked != 1 {
		t.Fatalf("the verifier mailed %d codes and Bob was asked %d times", w.mailed(), w.Bob.Asked)
	}
}

// A failure on Bob's side is not a verifier outage: a refused signature, a
// person changed since it was selected, or a cancelled run is reported as
// itself, at once, and nothing is retried. A verifier that cannot be reached
// is the outage.
func TestEnrollReportsBobsOwnFailuresAsThemselves(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	delays := mailboxRetryDelays
	mailboxRetryDelays = []time.Duration{30 * time.Second}
	t.Cleanup(func() { mailboxRetryDelays = delays })
	w := newIssuanceWorld(t, ctx)
	invited := w.invite(t, ctx, "verified-email")

	w.Mailbox.stop(t)
	if _, err := w.enroll(t, ctx, invited.Invitation, ""); refusalCode(err) != "mailbox_verifier_unavailable" {
		t.Fatalf("enroll with the verifier unreachable: %v", err)
	}
	w.Mailbox.serve(t)

	w.Bob.Passphrase = "not Bob's passphrase"
	_, err := w.enroll(t, ctx, invited.Invitation, "")
	if err == nil || refusalCode(err) == "mailbox_verifier_unavailable" {
		t.Fatalf("a refused signature was reported as %v", err)
	}
	if w.mailed() != 0 {
		t.Fatalf("the verifier mailed a code for an unsigned start")
	}
	w.Bob.Passphrase = ""

	var began time.Time
	w.Bob.BeforeCode = func() {
		records, err := awconfig.HumanRecords(w.Domain)
		if err != nil || len(records) != 1 {
			t.Fatalf("Bob's prepared people: %v, %v", records, err)
		}
		changed := records[0]
		changed.RegistryURL = "https://registry.changed.example"
		if err := awconfig.SaveHumanRecord(changed); err != nil {
			t.Fatal(err)
		}
		began = time.Now()
	}
	_, err = w.enroll(t, ctx, invited.Invitation, "")
	if err == nil || refusalCode(err) == "mailbox_verifier_unavailable" || !strings.Contains(err.Error(), "changed after it was selected") {
		t.Fatalf("a person changed before completion was reported as %v", err)
	}
	if elapsed := time.Since(began); elapsed > 20*time.Second {
		t.Fatalf("the local refusal was retried for %s", elapsed)
	}

	cancelled, stop := context.WithCancel(ctx)
	w.Bob.BeforeCode = stop
	_, err = w.enroll(t, cancelled, invited.Invitation, "")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled run was reported as %v", err)
	}
}
