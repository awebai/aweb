package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/idexchange"
	"github.com/awebai/aw/internal/standinghome"
)

// bodyFile writes body to a file for --body-file.
func bodyFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "body.md")
	if err := os.WriteFile(path, []byte(body+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// received is the one message with id in client's inbox.
func received(t *testing.T, ctx context.Context, client *awid.Client, id string) awid.InboxMessage {
	t.Helper()
	inbox, err := client.Inbox(ctx, awid.InboxParams{Limit: 1, MessageID: id})
	if err != nil {
		t.Fatalf("read %s: %v", id, err)
	}
	if len(inbox.Messages) != 1 {
		t.Fatalf("message %s not received: %+v", id, inbox)
	}
	return inbox.Messages[0]
}

// shownMessage is the one message `mail show --message-id` gives home.
func shownMessage(t *testing.T, ctx context.Context, bin string, home standinghome.Home, team, id string) struct {
	MessageID, Subject, Body, VerificationStatus string
} {
	t.Helper()
	show := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", home.Root, "--team", team, "mail", "show", "--message-id", id, "--json")
	var answer mailShowAnswer
	if show.exit != 0 || json.Unmarshal(show.stdout, &answer) != nil || len(answer.Messages) != 1 {
		t.Fatalf("mail show %s: exit %d; stdout=%s stderr=%s", id, show.exit, show.stdout, show.stderr)
	}
	m := answer.Messages[0]
	return struct{ MessageID, Subject, Body, VerificationStatus string }{m.MessageID, m.Subject, m.Body, m.VerificationStatus}
}

// sendAnswer is aw's SendMessageResponse as the JSON answer.
type sendAnswer struct {
	MessageID      string `json:"message_id"`
	ConversationID string `json:"conversation_id"`
}

func decodeSend(t *testing.T, r awebRun) sendAnswer {
	t.Helper()
	if r.exit != 0 {
		t.Fatalf("exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	var answer sendAnswer
	if err := json.Unmarshal(r.stdout, &answer); err != nil || answer.MessageID == "" {
		t.Fatalf("stdout %q: %v", r.stdout, err)
	}
	return answer
}

// A reply from a home with no keyring continues a plaintext conversation: the
// sender receives it, verified, as "Re: <title>" in the same conversation,
// and the source is acknowledged.
func TestMailReplyContinuesAPlaintextConversation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, aliceClient := member(t, ctx, w, "alice")
	bobHome, _, bob := member(t, ctx, w, "bob")
	source, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "plans", Body: "what next?"})
	if err != nil {
		t.Fatal(err)
	}

	reply := decodeSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "reply", source.MessageID, "--body-file", bodyFile(t, "the reply"), "--json"))
	if reply.ConversationID != source.ConversationID {
		t.Fatalf("reply went to conversation %s, not %s", reply.ConversationID, source.ConversationID)
	}
	// bob reads the reply as a standing home does, verifying its sender.
	got := shownMessage(t, ctx, bin, bobHome, w.teamID, reply.MessageID)
	if got.Subject != "Re: plans" || got.Body != "the reply" || got.VerificationStatus != "verified" {
		t.Fatalf("bob received %+v", got)
	}
	if src := received(t, ctx, aliceClient, source.MessageID); src.ReadAt == nil {
		t.Fatal("the replied message was not acknowledged")
	}
}

// A reply to encrypted mail, from a home whose keyring can send, is encrypted
// to the source's sender, who opens it.
func TestMailReplyEncryptsAnEncryptedConversation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := keyedMember(t, ctx, w, "alice")
	_, _, bob := keyedMember(t, ctx, w, "bob")
	source, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "sealed", Body: "secret", EncryptE2EE: true})
	if err != nil {
		t.Fatal(err)
	}

	reply := decodeSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "reply", source.MessageID, "--body-file", bodyFile(t, "sealed reply"), "--json"))
	got := received(t, ctx, bob, reply.MessageID)
	if got.ContentMode != awid.ContentModeEncryptedV2 || got.Body != "sealed reply" || got.DecryptError != "" {
		t.Fatalf("bob received %+v", got)
	}
}

// --e2ee from a home with no keyring is refused before any request: this
// client does not yet set up or publish encryption keys.
func TestMailReplyRefusesE2EEWithoutAKeyringBeforeAnyRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	home, _, requests := unconfirmedHome(t, ctx, w)
	r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", home.Root, "--team", w.teamID, "mail", "reply", "m-1", "--e2ee", "--body-file", bodyFile(t, "x"), "--json")
	if r.exit != 2 || !strings.Contains(string(r.stdout), "--plaintext") || requests() != 0 {
		t.Fatalf("--e2ee without a keyring: exit %d, %d requests; stdout=%s", r.exit, requests(), r.stdout)
	}
}

// Replying to mail this identity sent is refused with aw's guidance to
// continue the conversation instead; a subject is refused before any request.
func TestMailReplyRefusesOwnMailAndASubject(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, aliceClient := member(t, ctx, w, "alice")
	member(t, ctx, w, "bob")
	sent, err := aliceClient.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "bob", Subject: "mine", Body: "from alice"})
	if err != nil {
		t.Fatal(err)
	}
	own := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "reply", sent.MessageID, "--body-file", bodyFile(t, "x"), "--json")
	if own.exit != 2 || !strings.Contains(string(own.stdout), "--conversation-id "+sent.ConversationID) {
		t.Fatalf("a reply to own mail: exit %d; stdout=%s", own.exit, own.stdout)
	}
	subject := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "mail", "reply", sent.MessageID, "--subject", "new", "--body-file", bodyFile(t, "x"), "--json")
	if subject.exit != 2 || !strings.Contains(string(subject.stdout), "title is fixed") {
		t.Fatalf("a reply with a subject: exit %d; stdout=%s", subject.exit, subject.stdout)
	}
}

// A new thread to a teammate's alias, to their address and to their did:key
// each reach them verified, each in a new conversation of its own.
func TestMailSendStartsANewThreadByAliasAddressAndDID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := member(t, ctx, w, "alice")
	bobHome, bobKey, _ := member(t, ctx, w, "bob")

	seen := map[string]bool{}
	for _, to := range [][]string{
		{"--to", "bob"},
		{"--to-address", w.domain + "/bob"},
		{"--to-did", didOf(bobKey)},
	} {
		args := append([]string{"--identity-home", alice.Root, "--team", w.teamID, "mail", "send"}, to...)
		args = append(args, "--subject", "hello "+to[0], "--body-file", bodyFile(t, "to bob by "+to[0]), "--json")
		sent := decodeSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil, args...))
		if sent.ConversationID == "" || seen[sent.ConversationID] {
			t.Fatalf("%s: conversation %q is not a new thread", to[0], sent.ConversationID)
		}
		seen[sent.ConversationID] = true
		got := shownMessage(t, ctx, bin, bobHome, w.teamID, sent.MessageID)
		if got.Subject != "hello "+to[0] || got.Body != "to bob by "+to[0] || got.VerificationStatus != "verified" {
			t.Fatalf("%s: bob received %+v", to[0], got)
		}
	}
}

// --conversation-id continues an existing conversation.
func TestMailSendContinuesAConversation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := member(t, ctx, w, "alice")
	bobHome, _, bob := member(t, ctx, w, "bob")
	source, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "thread", Body: "start"})
	if err != nil {
		t.Fatal(err)
	}
	sent := decodeSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "send", "--conversation-id", source.ConversationID, "--body-file", bodyFile(t, "more"), "--json"))
	if sent.ConversationID != source.ConversationID {
		t.Fatalf("continued conversation %s, not %s", sent.ConversationID, source.ConversationID)
	}
	if got := shownMessage(t, ctx, bin, bobHome, w.teamID, sent.MessageID); got.Body != "more" || got.VerificationStatus != "verified" {
		t.Fatalf("bob received %+v", got)
	}
}

// A name that is no member of the team is refused with aw's guidance.
func TestMailSendRefusesAnUnknownAlias(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := member(t, ctx, w, "alice")
	r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "send", "--to", "nobody", "--subject", "s", "--body-file", bodyFile(t, "x"), "--json")
	if r.exit != 2 || !strings.Contains(string(r.stdout), "nobody") {
		t.Fatalf("an unknown alias: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
}

// Malformed sends are usage refusals, and --e2ee from a home with no keyring
// is refused among the local checks: none sends a request.
func TestMailSendRefusesBeforeAnyRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	home, _, requests := unconfirmedHome(t, ctx, w)
	body := bodyFile(t, "x")
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--to", "bob", "--body-file", body}, "--subject"},
		{[]string{"--body-file", body}, "recipient"},
		{[]string{"--to", "bob", "--to-did", "did:key:z6Mk", "--subject", "s", "--body-file", body}, "mutually exclusive"},
		{[]string{"--conversation-id", "c-1", "--to", "bob", "--body-file", body}, "--conversation-id"},
		{[]string{"--conversation-id", "c-1", "--subject", "s", "--body-file", body}, "title is fixed"},
		{[]string{"--to", "bob", "--subject", "s", "--e2ee", "--plaintext", "--body-file", body}, "mutually exclusive"},
		{[]string{"--to", "bob", "--subject", "s", "--e2ee", "--body-file", body}, "--plaintext"},
	} {
		args := append([]string{"--identity-home", home.Root, "--team", w.teamID, "mail", "send"}, c.args...)
		r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil, append(args, "--json")...)
		if r.exit != 2 || !strings.Contains(string(r.stdout), c.want) {
			t.Fatalf("%v: exit %d; stdout=%s stderr=%s", c.args, r.exit, r.stdout, r.stderr)
		}
	}
	if got := requests(); got != 0 {
		t.Fatalf("%d requests were sent", got)
	}
}

// An alias the agent list lacks is confirmed by the team's live roster at the
// home's pinned registry, and the send is retargeted to the member's did:key,
// which only the roster supplies. The member here was admitted but never
// connected, so the service, which does not know it, refuses the delivery;
// the refusal names the roster's key.
func TestMailSendConfirmsAnAliasByTheLiveRoster(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := member(t, ctx, w, "alice")
	carolKey := newKey(t)
	w.admit(t, ctx, "carol", carolKey)
	r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "send", "--to", "carol", "--subject", "s", "--body-file", bodyFile(t, "to carol"), "--json")
	if r.exit != 2 || !strings.Contains(string(r.stdout), didOf(carolKey)) {
		t.Fatalf("an alias only the live roster names: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
}

// An encrypted send needs the active key published, as aw's does: a valid
// keyring the service has never seen is refused for mail send --e2ee and for
// an inherited encrypted reply, and the published neighbour sends encrypted.
func TestEncryptedMailNeedsThePublishedKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	unpublished, key, _ := member(t, ctx, w, "alice")
	addKey(t, ctx, unpublished, key)
	_, _, bob := keyedMember(t, ctx, w, "bob")
	published, _, _ := keyedMember(t, ctx, w, "carol")

	send := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", unpublished.Root, "--team", w.teamID, "mail", "send", "--to", "bob", "--subject", "s", "--e2ee", "--body-file", bodyFile(t, "x"), "--json")
	if send.exit != 2 || !strings.Contains(string(send.stdout), "published") {
		t.Fatalf("send --e2ee with an unpublished key: exit %d; stdout=%s", send.exit, send.stdout)
	}
	// dave's first key is published, so bob can encrypt to it; dave then
	// rotates locally to a key the service has not seen.
	dave, daveKey, _ := keyedMember(t, ctx, w, "dave")
	source, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "dave", Subject: "sealed", Body: "secret", EncryptE2EE: true})
	if err != nil {
		t.Fatal(err)
	}
	addKey(t, ctx, dave, daveKey)
	reply := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", dave.Root, "--team", w.teamID, "mail", "reply", source.MessageID, "--body-file", bodyFile(t, "x"), "--json")
	if reply.exit != 2 || !strings.Contains(string(reply.stdout), "published") {
		t.Fatalf("an encrypted reply with an unpublished key: exit %d; stdout=%s stderr=%s", reply.exit, reply.stdout, reply.stderr)
	}

	sent := decodeSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", published.Root, "--team", w.teamID, "mail", "send", "--to", "bob", "--subject", "s", "--e2ee", "--body-file", bodyFile(t, "sealed by carol"), "--json"))
	got := received(t, ctx, bob, sent.MessageID)
	if got.ContentMode != awid.ContentModeEncryptedV2 || got.Body != "sealed by carol" {
		t.Fatalf("bob received %+v", got)
	}
}

// A new plaintext thread reads no encryption keys, as aw's does: a damaged
// keyring does not stop it. A continuation, which may use the keys, still
// refuses the damaged keyring.
func TestPlaintextNewThreadDoesNotReadTheKeyring(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, key, _ := member(t, ctx, w, "alice")
	bobHome, _, _ := member(t, ctx, w, "bob")
	addKey(t, ctx, alice, key)
	if err := os.Remove(activeKeyPath(t, alice)); err != nil {
		t.Fatal(err)
	}
	sent := decodeSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "send", "--to", "bob", "--subject", "plain", "--body-file", bodyFile(t, "no keys needed"), "--json"))
	if got := shownMessage(t, ctx, bin, bobHome, w.teamID, sent.MessageID); got.Body != "no keys needed" {
		t.Fatalf("bob received %+v", got)
	}
	cont := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "send", "--conversation-id", sent.ConversationID, "--body-file", bodyFile(t, "x"), "--json")
	if cont.exit != 2 {
		t.Fatalf("a continuation with a damaged keyring: exit %d; stdout=%s", cont.exit, cont.stdout)
	}
}

// registeredMember is a member with a registered did:aw of kind (agent or
// human): its ID certificate issued by the namespace and registered, its
// address bound, a global team certificate claiming both, connected with its
// ID chain so the service observes the kind, and a bound home in aw's
// global-identity form. It has no keyring.
func registeredMember(t *testing.T, ctx context.Context, w *teamWorld, alias, kind string) (standinghome.Home, ed25519.PrivateKey, string) {
	t.Helper()
	key := newKey(t)
	didKey := didOf(key)
	didAW := awid.ComputeStableID(key.Public().(ed25519.PublicKey))
	url := w.stack.RegistryURL
	if _, err := w.registry.RegisterIdentity(ctx, url, didKey, didAW, key); err != nil {
		t.Fatalf("register %s: %v", alias, err)
	}
	evidence := idexchange.StatusAt(w.registry, w.stack.TXTResolver(), url).IDChainEvidence(ctx, nil, awid.IDChainSubject{ID: didAW, DIDKey: didKey}, w.domain)
	bundle, err := awid.IssueIDChild(awconfig.IDIssuanceFileStore{Dir: filepath.Join(t.TempDir(), "issuance")}, awid.IDChild{
		ID: didAW, Domain: w.domain, Parent: map[string]any{"kind": "namespace", "id": w.domain}, Kind: kind,
	}, nil, evidence, awid.KeySigner(w.namespaceKey), time.Now())
	if err != nil {
		t.Fatalf("issue %s as %s: %v", alias, kind, err)
	}
	if _, err := w.registry.RegisterIDCertificateAt(ctx, url, bundle, awid.KeySigner(key), nil, nil); err != nil {
		t.Fatalf("register %s's ID certificate: %v", alias, err)
	}
	address := w.domain + "/" + alias
	if _, err := w.registry.RegisterAddressAt(ctx, url, w.domain, alias, didAW, didKey, w.namespaceKey); err != nil {
		t.Fatalf("register %s's address: %v", alias, err)
	}
	cert, err := awid.SignTeamCertificate(w.teamKey, awid.TeamCertificateFields{
		Team: w.teamID, MemberDIDKey: didKey, MemberDIDAW: didAW, MemberAddress: address, Alias: alias, IdentityScope: awid.IdentityModeGlobal,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.registry.RegisterCertificate(ctx, url, w.domain, w.team, cert, w.teamKey); err != nil {
		t.Fatalf("register %s's team certificate: %v", alias, err)
	}
	client, err := awid.NewWithCertificate(w.stack.ServerURL, key, cert)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.SetIDChain(bundle); err != nil {
		t.Fatal(err)
	}
	resp, err := client.DoRaw(ctx, http.MethodPost, "/v1/connect", "application/json",
		map[string]string{"hostname": "test-host", "workspace_path": t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	connected, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		t.Fatalf("connect %s: %d %s", alias, resp.StatusCode, connected)
	}
	home := boundMember(t, w, alias, key, cert, w.stack.ServerURL)
	writeIdentity(t, home.Root, awconfig.WorktreeIdentity{DID: didKey, StableID: didAW, Address: address, RegistryURL: url})
	if err := awconfig.SaveInstalledIDChain(home.Root, bundle); err != nil {
		t.Fatal(err)
	}
	return home, key, string(connected)
}

// publishAtRegistry adds a key to the home's keyring for its did:aw and
// publishes it at the registry only.
func publishAtRegistry(t *testing.T, ctx context.Context, w *teamWorld, home standinghome.Home, key ed25519.PrivateKey) {
	t.Helper()
	didAW := awid.ComputeStableID(key.Public().(ed25519.PublicKey))
	assertion, err := standinghome.AddEncryptionKey(ctx, home.Root, key, standinghome.Bound{DIDKey: didOf(key), DIDAW: didAW}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.registry.PublishEncryptionKey(ctx, w.stack.RegistryURL, didAW, assertion); err != nil {
		t.Fatalf("publish at the registry: %v", err)
	}
}

// A registered person, whom the service's agent list omits by design, sends
// encrypted mail once its pinned registry publishes the active key. A
// registered agent whose key the registry lacks is refused.
func TestEncryptedMailFromARegisteredIdentityNeedsTheRegistryKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	_, _, bob := keyedMember(t, ctx, w, "bob")

	person, personKey, connected := registeredMember(t, ctx, w, "pat", "human")
	if !strings.Contains(connected, "human") {
		t.Fatalf("the service did not observe pat as a person: %s", connected)
	}
	publishAtRegistry(t, ctx, w, person, personKey)
	sent := decodeSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", person.Root, "--team", w.teamID, "mail", "send", "--to", "bob", "--subject", "s", "--e2ee", "--body-file", bodyFile(t, "sealed by a person"), "--json"))
	got := received(t, ctx, bob, sent.MessageID)
	if got.ContentMode != awid.ContentModeEncryptedV2 || got.Body != "sealed by a person" {
		t.Fatalf("bob received %+v", got)
	}

	agent, agentKey, _ := registeredMember(t, ctx, w, "rae", "agent")
	if _, err := standinghome.AddEncryptionKey(ctx, agent.Root, agentKey, standinghome.Bound{DIDKey: didOf(agentKey), DIDAW: awid.ComputeStableID(agentKey.Public().(ed25519.PublicKey))}, time.Now); err != nil {
		t.Fatal(err)
	}
	refused := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", agent.Root, "--team", w.teamID, "mail", "send", "--to", "bob", "--subject", "s", "--e2ee", "--body-file", bodyFile(t, "x"), "--json")
	if refused.exit != 2 || !strings.Contains(string(refused.stdout), "published") {
		t.Fatalf("a registered agent whose key the registry lacks: exit %d; stdout=%s stderr=%s", refused.exit, refused.stdout, refused.stderr)
	}
}
