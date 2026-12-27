package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// publishedKey is the encryption key that the person's registry holds as
// current.
func (w personTeamWorld) publishedKey(t *testing.T, ctx context.Context) *awid.EncryptionKeyAssertion {
	t.Helper()
	registry := awid.NewAWIDRegistryClient(w.op.stack.RegistryHTTPClient(t), w.op.stack.TXTResolver())
	if err := registry.Resolver.TrustRegistryOrigin(w.op.stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	resolved, err := registry.ResolveKeyAtOnce(ctx, w.op.stack.RegistryURL, w.person.Person.StableID)
	if err != nil {
		t.Fatalf("read the person's published key: %v", err)
	}
	return resolved.EncryptionKey
}

// A person who holds their own key and an agent hold an encrypted thread both
// ways (docs/e2e-messaging-contract.md, "Mail with a person"): connecting
// publishes the person's first key with custody self, their new thread with
// --encrypt is encrypted to the agent's key and to their own, the agent's
// reply keeps the thread's encryption, and the person reads it and answers
// in kind. Without the flag the person's mail is plaintext, as any mail. The person's
// keys are derived from their signing key: a second machine that holds only
// the same signing key and the person's public record reads the history, and
// nothing of the keys is written beside the record.
func TestPersonAndAgentHoldAnEncryptedThread(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx).connected(t, ctx)
	prompts := 0
	w.asPerson(t, &prompts)
	t.Chdir(canonicalDir(t))
	id := w.person.Person.StableID
	if run := w.agentRun(t, "id", "encryption-key", "setup"); run.exit != 0 {
		t.Fatalf("the agent's key: exit %d: %s %s", run.exit, run.stdout, run.stderr)
	}
	// Connecting published the person's first key.
	connected := w.publishedKey(t, ctx)
	if connected == nil || connected.Custody != awid.EncryptionKeyCustodySelf || connected.PreviousEncryptionKeyID != nil {
		t.Fatalf("after connecting the person's published key is %+v, want their first key with custody self", connected)
	}

	plainID := w.personRun(t, &prompts, "mail", "send", "--to", "seat", "--subject", "Plain", "--body", "As any mail").answer(t, "conversation_id", "delivered_at", "message_id", "recipient_did", "status")["message_id"].(string)
	if plain := message(t, w.agentRun(t, "mail", "inbox").inbox(t), plainID); plain.ContentMode == awid.ContentModeEncryptedV2 || plain.Body != "As any mail" {
		t.Fatalf("the person's mail with no flag reached the agent as %+v, want plaintext", plain)
	}
	if run := w.personRun(t, &prompts, "mail", "send", "--to", "seat", "--subject", "Both", "--body", "No", "--encrypt", "--e2ee"); run.exit == 0 || prompts != 1 {
		t.Fatalf("--encrypt with --e2ee: exit %d, %d prompts; want a refusal before the key is asked for: %s", run.exit, prompts, run.stdout)
	}

	run := w.personRun(t, &prompts, "mail", "send", "--to", "seat", "--subject", "Review", "--body", "Please review", "--encrypt")
	sent := run.answer(t, "conversation_id", "delivered_at", "message_id", "status")
	sentID, conversation := sent["message_id"].(string), sent["conversation_id"].(string)
	if strings.Contains(string(run.stderr), "can read this mail") {
		t.Fatalf("the person's mail to an agent that holds its own key names a service: %s", run.stderr)
	}
	published := w.publishedKey(t, ctx)
	if published == nil || published.Signature != connected.Signature {
		t.Fatalf("the person's published key is %+v after their first mail, want the one of the connect unchanged", published)
	}
	if err := awid.VerifyEncryptionKeyAssertion(published, w.person.Person.DIDKey, id, time.Now().UTC()); err != nil {
		t.Fatalf("the person's published key does not verify: %v", err)
	}

	encrypted := func(t *testing.T, mail awid.InboxMessage, subject, body string) {
		t.Helper()
		if mail.ContentMode != awid.ContentModeEncryptedV2 || mail.Subject != subject || mail.Body != body || mail.VerificationStatus != awid.Verified || mail.DecryptError != "" {
			t.Fatalf("mail %s is %+v, want the verified encrypted mail %q: %q", mail.MessageID, mail, subject, body)
		}
	}
	received := message(t, w.agentRun(t, "mail", "inbox").inbox(t), sentID)
	encrypted(t, received, "Review", "Please review")
	if received.FromStableID != id {
		t.Fatalf("the agent received the mail from %s, want %s", received.FromStableID, id)
	}
	answer := w.agentRun(t, "mail", "reply", sentID, "--body", "Reviewed").answer(t, "conversation_id", "delivered_at", "message_id", "status")
	answerID := answer["message_id"].(string)
	if answer["conversation_id"] != conversation {
		t.Fatalf("the agent answered in %v, want conversation %s", answer["conversation_id"], conversation)
	}
	encrypted(t, message(t, w.personRun(t, &prompts, "mail", "inbox").inbox(t), answerID), "Re: Review", "Reviewed")
	// The person's reply inherits the thread's encryption.
	replyID := w.personRun(t, &prompts, "mail", "reply", answerID, "--body", "Thanks").answer(t, "conversation_id", "delivered_at", "message_id", "status")["message_id"].(string)
	encrypted(t, message(t, w.agentRun(t, "mail", "inbox").inbox(t), replyID), "Re: Review", "Thanks")
	// So does a mail that names the thread alone.
	moreID := w.personRun(t, &prompts, "mail", "send", "--conversation-id", conversation, "--body", "One more").answer(t, "conversation_id", "delivered_at", "message_id", "status")["message_id"].(string)
	encrypted(t, message(t, w.agentRun(t, "mail", "inbox").inbox(t), moreID), "", "One more")

	record := w.recordDir(t)
	entries, err := os.ReadDir(record)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if name := entry.Name(); strings.Contains(name, "encryption") || strings.HasSuffix(name, ".key") {
			t.Fatalf("%s was written beside the person's record: their keys are derived, not stored", name)
		}
	}

	// A second machine: another home, with the person's public record and a
	// keychain that holds the same signing key and nothing else.
	blob, err := w.person.Keychain.LoadHumanKey(id)
	if err != nil {
		t.Fatal(err)
	}
	firstHome := os.Getenv("HOME")
	relative, err := filepath.Rel(firstHome, record)
	if err != nil {
		t.Fatal(err)
	}
	secondHome := canonicalDir(t)
	if err := os.CopyFS(filepath.Join(secondHome, relative), os.DirFS(record)); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", secondHome)
	second := w
	second.person.Keychain = &memoryKeychain{}
	if err := second.person.Keychain.SaveHumanKey(id, blob); err != nil {
		t.Fatal(err)
	}
	second.asPerson(t, &prompts)
	history := second.personRun(t, &prompts, "mail", "inbox", "--show-all").inbox(t)
	encrypted(t, message(t, history, answerID), "Re: Review", "Reviewed")
}

// At granting a person's client makes their next key, with custody
// hosted_custodial, and seals a copy of that one key to the service's key
// (docs/identity.md, "A grant held by a service"); when the grant ends it
// makes the next key again, with custody self. The service opens its copy to
// exactly the published key. While the person's key is held by a service, an
// agent's explicit --e2ee to them is refused before anything is sent.
func TestPersonSharesAndTakesBackTheirEncryptionKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx).connected(t, ctx)
	prompts := 0
	w.asPerson(t, &prompts)
	t.Chdir(canonicalDir(t))
	if run := w.agentRun(t, "id", "encryption-key", "setup"); run.exit != 0 {
		t.Fatalf("the agent's key: exit %d: %s %s", run.exit, run.stdout, run.stderr)
	}
	firstMail := w.personRun(t, &prompts, "mail", "send", "--to", "seat", "--subject", "First", "--body", "Before the grant", "--encrypt").answer(t, "conversation_id", "delivered_at", "message_id", "status")
	firstID, thread := firstMail["message_id"].(string), firstMail["conversation_id"].(string)
	first := w.publishedKey(t, ctx)
	// The agent's answer is wrapped to the person's first key.
	answerID := w.agentRun(t, "mail", "reply", firstID, "--body", "To your first key").answer(t, "conversation_id", "delivered_at", "message_id", "status")["message_id"].(string)

	service, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	asPerson := func(t *testing.T, act func(messaging)) {
		t.Helper()
		m, err := personMessaging(ctx, w.atTerminal(&prompts, &bytes.Buffer{}), "", "grant a service")
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		act(m)
	}
	var shared sharedPersonKey
	asPerson(t, func(m messaging) {
		if shared, err = m.sharePersonEncryptionKey(ctx, service.PublicKey().Bytes()); err != nil {
			t.Fatalf("share the person's key: %v", err)
		}
	})
	held := w.publishedKey(t, ctx)
	if held == nil || held.Custody != awid.EncryptionKeyCustodyHosted || held.EncryptionKeyID == first.EncryptionKeyID ||
		held.PreviousEncryptionKeyID == nil || *held.PreviousEncryptionKeyID != first.EncryptionKeyID || held.Signature != shared.Assertion.Signature {
		t.Fatalf("after granting the published key is %+v, want a new key after %s with custody hosted_custodial", held, first.EncryptionKeyID)
	}
	opened, err := awid.OpenPersonKeyCopy(shared.Copy, service)
	if err != nil {
		t.Fatalf("the service opens its copy: %v", err)
	}
	if openedID, err := awid.ComputeEncryptionKeyID(opened.PublicKey().Bytes()); err != nil || openedID != held.EncryptionKeyID {
		t.Fatalf("the service's copy is key %s (%v), want the published %s", openedID, err, held.EncryptionKeyID)
	}
	other, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := awid.OpenPersonKeyCopy(shared.Copy, other); err == nil {
		t.Fatal("another key than the service's opened the copy")
	}

	refused := w.agentRun(t, "mail", "send", "--to", "person", "--subject", "Strict", "--body", "End to end only", "--e2ee")
	if refused.exit == 0 || !strings.Contains(string(refused.stdout)+string(refused.stderr), "recipient_custodial_no_e2ee") {
		t.Fatalf("a strict --e2ee send to a person whose key a service holds: exit %d: %s %s", refused.exit, refused.stdout, refused.stderr)
	}

	// Asked for with --encrypt, or inherited by a reply into the encrypted
	// thread, the mail is encrypted to the held key, and the sender is told
	// first whose service can read it: the team's keyed lookup says that
	// this member is a person.
	const told = "can read this mail"
	asked := w.agentRun(t, "mail", "send", "--to", "person", "--subject", "Held", "--body", "To the held key", "--encrypt")
	heldID, _ := asked.answer(t, "conversation_id", "delivered_at", "message_id", "status")["message_id"].(string)
	if !strings.Contains(string(asked.stderr), told) {
		t.Fatalf("--encrypt to a person whose key a service holds did not say who can read it: %s", asked.stderr)
	}
	inherited := w.agentRun(t, "mail", "reply", firstID, "--body", "Into the thread, held")
	inheritedID, _ := inherited.answer(t, "conversation_id", "delivered_at", "message_id", "status")["message_id"].(string)
	if !strings.Contains(string(inherited.stderr), told) {
		t.Fatalf("a reply into the encrypted thread of a person whose key a service holds did not say who can read it: %s", inherited.stderr)
	}

	// A mail that names the thread alone goes to the current key too, not to
	// the one that the thread's earlier mails carry.
	continued := w.agentRun(t, "mail", "send", "--conversation-id", thread, "--body", "Naming the thread, held")
	continuedID, _ := continued.answer(t, "conversation_id", "delivered_at", "message_id", "status")["message_id"].(string)
	if !strings.Contains(string(continued.stderr), told) {
		t.Fatalf("a mail that names the encrypted thread of a person whose key a service holds did not say who can read it: %s", continued.stderr)
	}
	// The person writes in the thread while the service holds their key: that
	// mail carries the held key.
	w.personRun(t, &prompts, "mail", "send", "--conversation-id", thread, "--body", "While the service holds it").answer(t, "conversation_id", "delivered_at", "message_id", "status")

	var own *awid.EncryptionKeyAssertion
	asPerson(t, func(m messaging) {
		if own, err = m.reclaimPersonEncryptionKey(ctx); err != nil {
			t.Fatalf("take the person's key back: %v", err)
		}
	})
	back := w.publishedKey(t, ctx)
	if back == nil || back.Custody != awid.EncryptionKeyCustodySelf || back.PreviousEncryptionKeyID == nil || *back.PreviousEncryptionKeyID != held.EncryptionKeyID ||
		back.EncryptionKeyID == first.EncryptionKeyID || back.Signature != own.Signature {
		t.Fatalf("after the grant ended the published key is %+v, want a new key after %s with custody self", back, held.EncryptionKeyID)
	}
	// Taking it back again changes nothing.
	asPerson(t, func(m messaging) {
		again, err := m.reclaimPersonEncryptionKey(ctx)
		if err != nil || again.EncryptionKeyID != back.EncryptionKeyID {
			t.Fatalf("taking the key back a second time: %+v, %v; want the same key %s", again, err, back.EncryptionKeyID)
		}
	})
	if now := w.publishedKey(t, ctx); now.Signature != back.Signature {
		t.Fatalf("a second take-back published %+v, want the key unchanged", now)
	}
	// Once it is theirs alone, no mail goes to the key that the service had,
	// though the thread's last mail carries it: also where the service lists
	// no such thread, and the recipient is read from that last mail.
	unlistedID := w.agentSendsWhere(t, ctx, thread, "Naming the thread, unlisted", "/v1/conversations", func(resp *http.Response) {
		resp.StatusCode, resp.Body = http.StatusNotFound, http.NoBody
	})
	// Nor when the team's service answers with the earlier key, still signed
	// and not expired: the person's registry says which one is current.
	earlierID := w.agentSendsWhere(t, ctx, thread, "Naming the thread, earlier key", "/v1/agents/by-did/", func(resp *http.Response) {
		var member map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&member); err != nil {
			t.Error(err)
		}
		member["encryption_key"] = held
		body, err := json.Marshal(member)
		if err != nil {
			t.Error(err)
		}
		resp.Body, resp.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	})
	alone := w.agentRun(t, "mail", "send", "--conversation-id", thread, "--body", "Naming the thread, taken back")
	aloneID, _ := alone.answer(t, "conversation_id", "delivered_at", "message_id", "status")["message_id"].(string)
	received := w.personRun(t, &prompts, "mail", "inbox", "--show-all").inbox(t)
	for _, id := range []string{aloneID, unlistedID, earlierID} {
		mail := message(t, received, id)
		if len(mail.Encrypted.Recipients) != 1 || mail.Encrypted.Recipients[0].EncryptionKeyID != back.EncryptionKeyID {
			t.Fatalf("mail %s, sent after the person took their key back, is encrypted to %+v, want their current key %s alone", id, mail.Encrypted.Recipients, back.EncryptionKeyID)
		}
	}
	// The mail of the first key is still read, two keys later, and a new
	// mail is encrypted with the key that is current now.
	history := w.personRun(t, &prompts, "mail", "inbox", "--show-all").inbox(t)
	if mail := message(t, history, answerID); mail.Body != "To your first key" || mail.ContentMode != awid.ContentModeEncryptedV2 || mail.DecryptError != "" {
		t.Fatalf("the mail to the person's first key reads %+v after two new keys", mail)
	}
	for id, body := range map[string]string{heldID: "To the held key", inheritedID: "Into the thread, held", continuedID: "Naming the thread, held", aloneID: "Naming the thread, taken back", unlistedID: "Naming the thread, unlisted", earlierID: "Naming the thread, earlier key"} {
		if mail := message(t, history, id); mail.Body != body || mail.ContentMode != awid.ContentModeEncryptedV2 || mail.DecryptError != "" || mail.VerificationStatus != awid.Verified {
			t.Fatalf("the mail reads %+v, want %q encrypted", mail, body)
		}
	}
	laterID := w.personRun(t, &prompts, "mail", "send", "--to", "seat", "--subject", "Later", "--body", "After the grant", "--encrypt").answer(t, "conversation_id", "delivered_at", "message_id", "status")["message_id"].(string)
	if mail := message(t, w.agentRun(t, "mail", "inbox").inbox(t), laterID); mail.Body != "After the grant" || mail.ContentMode != awid.ContentModeEncryptedV2 || mail.VerificationStatus != awid.Verified {
		t.Fatalf("the agent received %+v after the person took their key back", mail)
	}
}

// `aweb mail sync` sends a mail into a thread as the thread is: encrypted
// into an encrypted one, with the person's derived key, and it reads the
// encrypted mail of the thread, its own included. Its new thread is
// plaintext, as any mail. The person here is a founder, whose key their home
// holds; the other a person at a terminal, who starts the encrypted thread.
func TestMailSyncSendsAPersonsMailEncrypted(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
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
	asBob := []string{"--team", teamID, "--human", w.person.Person.StableID, "--human-domain", w.person.Domain}
	asFounder := []string{"--team", teamID, "--human", founder.ID, "--human-domain", founder.Domain}
	started := run(append([]string{"mail", "send", "--to", "founder", "--subject", "Review", "--body", "Please review", "--encrypt"}, asBob...)...)
	firstID, _ := started.answer(t, "conversation_id", "delivered_at", "message_id", "status")["message_id"].(string)
	thread, _ := started.answer(t, "conversation_id", "delivered_at", "message_id", "status")["conversation_id"].(string)

	sync := startMailSync(t, asFounder...)
	start := sync.until("synced line", lineIs("synced"))
	if mail := mailOf(t, start, firstID); mail["body"] != "Please review" || mail["subject"] != "Review" {
		t.Fatalf("the line of Bob's encrypted mail: %v", mail)
	}
	// The answer to a send: lines of other kinds, as of a reconnection, may
	// come between.
	sentLine := func(t *testing.T, lines []map[string]any, id string) map[string]any {
		t.Helper()
		for _, line := range lines {
			if line["type"] == "sent" && line["id"] == id {
				return line
			}
		}
		t.Fatalf("no sent line for %s in %v\n%s", id, lines, sync.stderr.String())
		return nil
	}
	received := func(t *testing.T, id, body string, encrypted bool) {
		t.Helper()
		mail := message(t, run(append([]string{"mail", "inbox", "--show-all"}, asBob...)...).inbox(t), id)
		if (mail.ContentMode == awid.ContentModeEncryptedV2) != encrypted || mail.Body != body || mail.VerificationStatus != awid.Verified || mail.FromStableID != founder.ID {
			t.Fatalf("Bob received %+v, want the founder's verified mail %q, encrypted: %v", mail, body, encrypted)
		}
	}

	sync.write(`{"op":"send","id":"c-1","conversation_id":"` + thread + `","body":"Reviewed"}`)
	lines := sync.until("line of the mail into the thread", lineIs("mail"))
	answer := sentLine(t, lines, "c-1")
	if answer["conversation_id"] != thread {
		t.Fatalf("the send into the encrypted thread was answered %v", answer)
	}
	answerID, _ := answer["message_id"].(string)
	if mine := mailOf(t, lines, answerID); mine["body"] != "Reviewed" {
		t.Fatalf("the process's line of its own encrypted mail: %v", mine)
	}
	received(t, answerID, "Reviewed", true)

	sync.write(`{"op":"send","id":"n-1","to":"bob","subject":"Next","body":"A new thread"}`)
	lines = sync.until("line of the mail that starts a thread", lineIs("mail"))
	newID, _ := sentLine(t, lines, "n-1")["message_id"].(string)
	received(t, newID, "A new thread", false)
}

// agentSendsWhere sends body into the encrypted thread as the agent, whose
// service's answer to every GET whose path holds path is changed by answer,
// and gives the mail's ID.
func (w personTeamWorld) agentSendsWhere(t *testing.T, ctx context.Context, thread, body, path string, answer func(*http.Response)) string {
	t.Helper()
	previous := teamServiceResolver
	teamServiceResolver = w.op.stack.TXTResolver()
	defer func() { teamServiceResolver = previous }()
	home := resolvedHome(t, w.agent)
	client, service, err := newTeamClient(ctx, home, "")
	if err != nil {
		t.Fatal(err)
	}
	c := messaging{Client: client, Service: service, Home: home}
	defer c.Close()
	changed := &changedAnswer{RoundTripper: http.DefaultTransport, path: path, answer: answer}
	c.Client.Client.SetHTTPClient(&http.Client{Transport: changed})
	if err := c.prepareToEncrypt(ctx); err != nil {
		t.Fatal(err)
	}
	sent, err := c.SendMessageByIdentity(ctx, &awid.SendMessageRequest{ConversationID: thread, Body: body, EncryptE2EE: true, E2EEInherited: true})
	if err != nil || changed.times == 0 {
		t.Fatalf("a mail with %s changed %d times: %v", path, changed.times, err)
	}
	return sent.MessageID
}

// changedAnswer passes every request on, and changes the answers of a path.
type changedAnswer struct {
	http.RoundTripper
	path   string
	answer func(*http.Response)
	times  int
}

func (c *changedAnswer) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := c.RoundTripper.RoundTrip(r)
	if err == nil && r.Method == http.MethodGet && strings.Contains(r.URL.Path, c.path) {
		c.times++
		c.answer(resp)
	}
	return resp, err
}

// A key that a person publishes as their own was never given to a service,
// whatever two of their machines read at one time; and one that is published
// so over a shared key is refused.
func TestAPersonsOwnKeyIsNeverOneThatAServiceHas(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx).connected(t, ctx)
	prompts := 0
	service, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	machine := func() (messaging, *awid.RegistryClient) {
		t.Helper()
		m, err := personMessaging(ctx, w.atTerminal(&prompts, &bytes.Buffer{}), "", "grant a service")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.Close() })
		registry, err := m.identityRegistry()
		if err != nil {
			t.Fatal(err)
		}
		return m, registry
	}

	// Both machines read the person's first key; one grants a service, and
	// the other takes the key back from what it read.
	one, _ := machine()
	other, registry := machine()
	published, _, counter, err := other.publishedPersonKey(ctx, registry)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := one.sharePersonEncryptionKey(ctx, service.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	created, err := time.Parse(time.RFC3339Nano, shared.Assertion.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	// The registry's current key is the latest: the other machine is.
	if _, err := standinghome.RotationTime(ctx, created, time.Now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := other.nextPersonKey(ctx, registry, published, counter, awid.EncryptionKeyCustodySelf); err != nil {
		t.Fatal(err)
	}
	given, err := awid.OpenPersonKeyCopy(shared.Copy, service)
	if err != nil {
		t.Fatal(err)
	}
	givenID, err := awid.ComputeEncryptionKeyID(given.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if current := w.publishedKey(t, ctx); current.Custody != awid.EncryptionKeyCustodySelf || current.EncryptionKeyID == givenID {
		t.Fatalf("the published key is %+v, and the service has key %s; want a key with custody self that it does not have", current, givenID)
	}

	// Another program publishes the shared key as the person's own.
	third, registry := machine()
	created, err = time.Parse(time.RFC3339Nano, w.publishedKey(t, ctx).CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	now, err := standinghome.RotationTime(ctx, created, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	mislabelled, err := awid.BuildEncryptionKeyAssertionWith(third.person.certificateSigner("test"), third.personKeys.did, third.personKeys.stableID, awid.EncryptionKeyCustodySelf, given.PublicKey().Bytes(), "", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.PublishEncryptionKey(ctx, third.Service.IdentityRegistry, third.personKeys.stableID, mislabelled); err != nil {
		t.Fatal(err)
	}
	var refused *refusal
	if err := third.preparePersonKey(ctx, true); !errors.As(err, &refused) || refused.code != "person_key_unknown" {
		t.Fatalf("a shared key published with custody self: %v, want person_key_unknown", err)
	}

	// With such a key at the registry the person connects all the same, is told
	// what is missing, and their mail goes and comes.
	var shown bytes.Buffer
	out, err := executePersonConnect(ctx, w.atTerminal(&prompts, &shown), w.op.base, "", w.op.stack.TXTResolver())
	if err != nil || out.Status != "connected" || !strings.Contains(shown.String(), "can't be sent encrypted mail yet") || !strings.Contains(shown.String(), "another program published it") {
		t.Fatalf("connect with a foreign key at the registry: %+v, %v; shown %q", out, err, shown.String())
	}
	w.asPerson(t, &prompts)
	t.Chdir(canonicalDir(t))
	sent, _ := w.personRun(t, &prompts, "mail", "send", "--to", "seat", "--subject", "Plain", "--body", "Hello").answer(t, "conversation_id", "delivered_at", "message_id", "recipient_did", "status")["message_id"].(string)
	if mail := message(t, w.agentRun(t, "mail", "inbox").inbox(t), sent); mail.Body != "Hello" {
		t.Fatalf("the person's plaintext mail reached the agent as %+v", mail)
	}
	reply, _ := w.agentRun(t, "mail", "reply", sent, "--body", "Hello back").answer(t, "conversation_id", "delivered_at", "message_id", "recipient_stable_id", "status")["message_id"].(string)
	if mail := message(t, w.personRun(t, &prompts, "mail", "inbox").inbox(t), reply); mail.Body != "Hello back" {
		t.Fatalf("the agent's answer reached the person as %+v", mail)
	}
}
