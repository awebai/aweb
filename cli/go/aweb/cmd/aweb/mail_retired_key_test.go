package main

import (
	"context"
	"crypto/ed25519"
	"reflect"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

// A person's honest key rotation leaves the mail they signed before it
// verified, so a question their words closed stays closed for its asker
// (aweb-aeif). The key was the ID's when the service received the mail: the
// registry log's rotation entry is later than the row's receipt time.
func TestAClosedQuestionStaysClosedAfterThePersonsKeyRotatesAndTheyLeave(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w, agent, person, both := personAndHelper(t, ctx)
	previous := identityPinResolver
	identityPinResolver = w.op.stack.TXTResolver()
	t.Cleanup(func() { identityPinResolver = previous })

	text := "Which shape?"
	asked := agent("ask", "--subject", "Shape", "--body", text, "--choice", "Round", "--choice", "Square").thread(t)
	conversation := asked.ConversationID
	words := person("reply", asked.MessageID, "--body", "Square").thread(t)
	closed := agent("answered", asked.MessageID, "--by", words.MessageID).thread(t)
	inWords := threadQuestion{MessageID: asked.MessageID, To: w.person.Person.StableID, V: 2, Text: &text, Choices: []string{"Round", "Square"},
		State: questionAnswered, ClosedBy: words.MessageID, AnsweredByAct: closed.MessageID}
	both(conversation, "", inWords)

	id := w.person.Person.StableID
	registry, err := registrysel.Client(w.op.stack.TXTResolver(), w.person.Person.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := w.person.Keychain.LoadHumanKey(id)
	if err != nil {
		t.Fatal(err)
	}
	old, err := awid.ImportHumanKeyBackup(blob, []byte(personPassphrase))
	if err != nil {
		t.Fatal(err)
	}
	received, err := time.Parse(time.RFC3339Nano, message(t, agent("inbox", "--show-all").inbox(t), words.MessageID).CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	awaitSecondAfter(t, ctx, received)
	if _, err := registry.RotateDIDKey(ctx, w.person.Person.RegistryURL, id, old, newKey(t)); err != nil {
		t.Fatalf("rotate the person's key at the registry: %v", err)
	}

	stays := func(after string) awid.InboxMessage {
		t.Helper()
		shown := agent("show", "--conversation-id", conversation).thread(t)
		got := message(t, awid.InboxResponse{Messages: shown.Messages}, words.MessageID)
		if got.VerificationStatus != awid.Verified {
			t.Fatalf("the person's words from before %s read %s, %+v", after, got.VerificationStatus, got.Responsibility)
		}
		if want := (threadState{Questions: []threadQuestion{inWords}}); !reflect.DeepEqual(shown.Thread, want) {
			t.Fatalf("after %s the agent reads %+v; want %+v", after, shown.Thread, want)
		}
		return got
	}
	stays("the key rotated")

	// The person leaves: what they answered before stays answered, and says so.
	head, err := idRevokeHead(ctx, idStatusAt(registry, w.op.stack.TXTResolver(), w.person.Person.RegistryURL), w.person.Domain, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RevokeIDCertificateAt(ctx, w.person.Person.RegistryURL, w.person.Domain, id, awid.KeySigner(w.person.NamespaceKey), &head, nil); err != nil {
		t.Fatalf("end the person's ID: %v", err)
	}
	if got := stays("the person's ID ended"); got.Responsibility == nil || got.Responsibility.EndedAt == "" {
		t.Errorf("the person's words do not say that their ID has ended since: %+v", got.Responsibility)
	}
}

// awaitSecondAfter returns once the clock is in a later second than at. A
// log entry's timestamp has second precision, so a rotation signed in the
// second the service received a mail in would not be later than it.
func awaitSecondAfter(t *testing.T, ctx context.Context, at time.Time) {
	t.Helper()
	timer := time.NewTimer(time.Until(at.Truncate(time.Second).Add(time.Second)))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

// An addressed sender's mail keeps its status after their honest key
// rotation only if the service received it while the key was theirs: what
// the retired key signs afterwards is a mismatch, and neither moves the
// reader's pin (aweb-aeif).
func TestAnAddressedSendersMailIsReadByTheKeyOfItsReceiptTime(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	bobHome, _, _ := member(t, ctx, w, "bob")
	pat, patKey, _ := registeredMember(t, ctx, w, "pat", "agent")
	send := func(body string) sendAnswer {
		t.Helper()
		return decodeSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
			"--identity-home", pat.Root, "mail", "send", "--to", "bob", "--subject", "Key", "--body-file", bodyFile(t, body), "--json"))
	}
	status := func(id string) string {
		t.Helper()
		return shownMessage(t, ctx, bin, bobHome, w.teamID, id).VerificationStatus
	}
	before := send("signed while the key was pat's")
	if got := status(before.MessageID); got != "verified" {
		t.Fatalf("before the rotation bob read pat's mail as %s", got)
	}
	awaitSecondAfter(t, ctx, time.Now())
	// pat's home keeps the old key: it is now whoever still holds it.
	if _, err := w.registry.RotateDIDKey(ctx, w.stack.RegistryURL, awid.ComputeStableID(patKey.Public().(ed25519.PublicKey)), patKey, newKey(t)); err != nil {
		t.Fatalf("rotate pat's key at the registry: %v", err)
	}
	if got := status(before.MessageID); got != "verified" {
		t.Fatalf("mail pat signed before their key rotated reads %s", got)
	}
	after := send("signed by the retired key")
	if got := status(after.MessageID); got != "identity_mismatch" {
		t.Fatalf("mail the retired key signed after the rotation reads %s", got)
	}
	if got := status(before.MessageID); got != "verified" {
		t.Fatalf("after the retired key's later mail, the earlier mail reads %s", got)
	}
}
