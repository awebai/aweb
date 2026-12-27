package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// mailShowAnswer is what channel-core reads from `mail show --message-id
// --json` (packages/channel-core/src/local_aw.ts:72): messages[] with the
// message's id, subject and body.
type mailShowAnswer struct {
	Messages []struct {
		MessageID          string `json:"message_id"`
		Subject            string `json:"subject"`
		Body               string `json:"body"`
		VerificationStatus string `json:"verification_status"`
	} `json:"messages"`
}

// A team message on the real service is read by the built binary with
// channel-core's exact argv. An inherited AWEB_URL names a counting server,
// which no request reaches: the read goes to the home's checked binding.
func TestMailShowReadsAMessageFromTheRealService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	decoy, decoyRequests := countingServer(t)

	aliceKey, bobKey := newKey(t), newKey(t)
	aliceCert, bobCert := w.admit(t, ctx, "alice", aliceKey), w.admit(t, ctx, "bob", bobKey)
	connectMember(t, ctx, w.stack.ServerURL, aliceKey, aliceCert)
	connectMember(t, ctx, w.stack.ServerURL, bobKey, bobCert)
	alice := boundMember(t, w, "alice", aliceKey, aliceCert, w.stack.ServerURL)

	bob, err := awid.NewWithCertificate(w.stack.ServerURL, bobKey, bobCert)
	if err != nil {
		t.Fatal(err)
	}
	sent, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "standing-mail", Body: "from bob, read by aweb"})
	if err != nil {
		t.Fatalf("bob sends: %v", err)
	}

	show := runAweb(t, ctx, bin, canonicalDir(t), decoy.URL, nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "show", "--message-id", sent.MessageID, "--json")
	if show.exit != 0 {
		t.Fatalf("mail show exit %d; stdout=%s stderr=%s", show.exit, show.stdout, show.stderr)
	}
	var answer mailShowAnswer
	if err := json.Unmarshal(show.stdout, &answer); err != nil {
		t.Fatalf("mail show stdout %q: %v", show.stdout, err)
	}
	if len(answer.Messages) != 1 || answer.Messages[0].MessageID != sent.MessageID ||
		answer.Messages[0].Subject != "standing-mail" || answer.Messages[0].Body != "from bob, read by aweb" {
		t.Fatalf("answer %+v", answer)
	}
	if got := decoyRequests.Load(); got != 0 {
		t.Fatalf("%d requests went to the inherited AWEB_URL", got)
	}
}

// Without --message-id there is nothing to show: a usage refusal with one
// error envelope and no request.
func TestMailShowNeedsAMessageID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	server, requests := countingServer(t)
	show := runAweb(t, ctx, bin, canonicalDir(t), server.URL, nil, "mail", "show", "--json")
	if show.exit != 2 || !strings.Contains(string(show.stdout), "--message-id") {
		t.Fatalf("exit %d; stdout=%s stderr=%s", show.exit, show.stdout, show.stderr)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("%d requests reached the server", got)
	}
}

// --newest windows a conversation, so it refuses a count below one, an exact
// --message-id and aw's --limit, before any request.
func TestMailShowNewestRefusesWrongUse(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	server, requests := countingServer(t)
	conversation := "00000000-0000-4000-8000-000000000000"
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--conversation-id", conversation, "--newest", "-1"}, "--newest must be 1 or more"},
		{[]string{"--conversation-id", conversation, "--newest", "0"}, "--newest must be 1 or more"},
		{[]string{"--message-id", "m-1", "--newest", "2"}, "pass --conversation-id"},
		{[]string{"--conversation-id", conversation, "--newest", "2", "--limit", "200"}, "--newest and --limit are mutually exclusive"},
	} {
		show := runAweb(t, ctx, bin, canonicalDir(t), server.URL, nil, append(append([]string{"mail", "show"}, tc.args...), "--json")...)
		if show.exit != 2 || !strings.Contains(string(show.stdout), tc.want) {
			t.Fatalf("%v: exit %d; stdout=%s stderr=%s; want %q", tc.args, show.exit, show.stdout, show.stderr, tc.want)
		}
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("%d requests reached the server", got)
	}
}

// sentTo sets up a recipient and a sender on the real stack, has the sender
// send the recipient one plaintext team message, and returns the recipient's
// bound home, key and the message id.
func sentTo(t *testing.T, ctx context.Context, w *teamWorld, recipient, sender string) (standinghome.Home, ed25519.PrivateKey, string) {
	t.Helper()
	aliceKey, bobKey := newKey(t), newKey(t)
	aliceCert, bobCert := w.admit(t, ctx, recipient, aliceKey), w.admit(t, ctx, sender, bobKey)
	connectMember(t, ctx, w.stack.ServerURL, aliceKey, aliceCert)
	connectMember(t, ctx, w.stack.ServerURL, bobKey, bobCert)
	alice := boundMember(t, w, recipient, aliceKey, aliceCert, w.stack.ServerURL)
	bob, err := awid.NewWithCertificate(w.stack.ServerURL, bobKey, bobCert)
	if err != nil {
		t.Fatal(err)
	}
	sent, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: recipient, Subject: "keyed", Body: "to a home with keys"})
	if err != nil {
		t.Fatalf("bob sends: %v", err)
	}
	return alice, aliceKey, sent.MessageID
}

// A home with its own keyring reads with its keys configured; a keyring
// signed for another identity is refused before the read.
func TestMailShowUsesTheHomesOwnKeys(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)

	alice, aliceKey, messageID := sentTo(t, ctx, w, "alice", "bob")
	addKey(t, ctx, alice, aliceKey)
	show := runAweb(t, ctx, bin, canonicalDir(t), w.stack.ServerURL, nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "show", "--message-id", messageID, "--json")
	if show.exit != 0 {
		t.Fatalf("mail show with the home's keys: exit %d; stdout=%s stderr=%s", show.exit, show.stdout, show.stderr)
	}

	other, _, otherMessage := sentTo(t, ctx, w, "carol", "dave")
	stranger := newKey(t)
	addKey(t, ctx, other, stranger)
	refused := runAweb(t, ctx, bin, canonicalDir(t), w.stack.ServerURL, nil,
		"--identity-home", other.Root, "--team", w.teamID, "mail", "show", "--message-id", otherMessage, "--json")
	if refused.exit != 2 || !strings.Contains(string(refused.stdout), "encryption key") {
		t.Fatalf("a keyring for another identity: exit %d; stdout=%s stderr=%s", refused.exit, refused.stdout, refused.stderr)
	}
}

// keyedMember is a connected member whose home has a keyring, with its active
// key published to the service as aw publishes it, and an SDK client that
// holds that key.
func keyedMember(t *testing.T, ctx context.Context, w *teamWorld, alias string) (standinghome.Home, ed25519.PrivateKey, *awid.Client) {
	t.Helper()
	home, key, client := member(t, ctx, w, alias)
	publishKey(t, ctx, home, key, client, time.Now)
	return home, key, client
}

// member is a connected member with a bound home and no keyring, and an SDK
// client for it.
func member(t *testing.T, ctx context.Context, w *teamWorld, alias string) (standinghome.Home, ed25519.PrivateKey, *awid.Client) {
	t.Helper()
	key := newKey(t)
	cert := w.admit(t, ctx, alias, key)
	connectMember(t, ctx, w.stack.ServerURL, key, cert)
	home := boundMember(t, w, alias, key, cert, w.stack.ServerURL)
	client, err := awid.NewWithCertificate(w.stack.ServerURL, key, cert)
	if err != nil {
		t.Fatal(err)
	}
	return home, key, client
}

// publishKey adds a key to the home's keyring at clock's time, publishes it
// and sets it on client.
func publishKey(t *testing.T, ctx context.Context, home standinghome.Home, key ed25519.PrivateKey, client *awid.Client, clock func() time.Time) {
	t.Helper()
	if _, err := standinghome.AddEncryptionKey(ctx, home.Root, key, standinghome.Bound{DIDKey: didOf(key)}, clock); err != nil {
		t.Fatal(err)
	}
	active, err := standinghome.LoadActiveEncryptionKey(home.Root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.PublishMyEncryptionKey(ctx, active.Assertion); err != nil {
		t.Fatalf("publish the encryption key: %v", err)
	}
	client.SetE2EEKey(active.Assertion, active.Private)
}

func showBody(t *testing.T, ctx context.Context, bin string, home standinghome.Home, team, messageID string) string {
	t.Helper()
	show := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", home.Root, "--team", team, "mail", "show", "--message-id", messageID, "--json")
	if show.exit != 0 {
		t.Fatalf("mail show %s: exit %d; stdout=%s stderr=%s", messageID, show.exit, show.stdout, show.stderr)
	}
	var answer mailShowAnswer
	if err := json.Unmarshal(show.stdout, &answer); err != nil || len(answer.Messages) != 1 {
		t.Fatalf("mail show %s stdout %q: %v", messageID, show.stdout, err)
	}
	return answer.Messages[0].Body
}

// Encrypted mail opens with the active key, and mail sealed before a rotation
// opens with the archived key its wrap names.
func TestMailShowOpensEncryptedMailWithActiveAndArchivedKeys(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, aliceKey, aliceClient := keyedMember(t, ctx, w, "alice")
	_, _, bob := keyedMember(t, ctx, w, "bob")

	before, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "sealed", Body: "for the first key", EncryptE2EE: true})
	if err != nil {
		t.Fatalf("bob sends encrypted: %v", err)
	}
	// The rotation waits for the clock to pass the first key's second, as aw's does.
	publishKey(t, ctx, alice, aliceKey, aliceClient, time.Now)
	_, _, carol := keyedMember(t, ctx, w, "carol")
	after, err := carol.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "sealed", Body: "for the second key", EncryptE2EE: true})
	if err != nil {
		t.Fatalf("carol sends encrypted: %v", err)
	}

	if body := showBody(t, ctx, bin, alice, w.teamID, after.MessageID); body != "for the second key" {
		t.Fatalf("the active key opened %q", body)
	}
	if body := showBody(t, ctx, bin, alice, w.teamID, before.MessageID); body != "for the first key" {
		t.Fatalf("the archived key opened %q", body)
	}
}

// A keyring whose active private key file is missing is refused, not read as
// a home with no keys.
func TestMailShowRefusesAKeyringMissingItsKeyFile(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, aliceKey, messageID := sentTo(t, ctx, w, "alice", "bob")
	addKey(t, ctx, alice, aliceKey)
	if err := os.Remove(activeKeyPath(t, alice)); err != nil {
		t.Fatal(err)
	}
	show := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "show", "--message-id", messageID, "--json")
	if show.exit != 2 || strings.Contains(string(show.stderr), "no encryption keys") {
		t.Fatalf("a keyring missing its key file: exit %d; stdout=%s stderr=%s", show.exit, show.stdout, show.stderr)
	}
}

// activeKeyPath is the home's active private key file, as its keyring names it.
func activeKeyPath(t *testing.T, home standinghome.Home) string {
	t.Helper()
	state, err := awconfig.LoadEncryptionKeyStateFrom(filepath.Join(home.Root, standinghome.KeyringFile))
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(home.Root, state.ActiveRecord().PrivateKeyPath)
}

// With an unconfirmed team key, which would send the reconfirmation to the
// registry, a linked active key is refused before any request.
func TestMailShowRefusesALinkedKeyBeforeReconfirmation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	home, key, requests := unconfirmedHome(t, ctx, w)
	addKey(t, ctx, home, key)
	keyPath := activeKeyPath(t, home)
	if err := os.Rename(keyPath, keyPath+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(keyPath+".real", keyPath); err != nil {
		t.Fatal(err)
	}
	show := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", home.Root, "--team", w.teamID, "mail", "show", "--message-id", "m-1", "--json")
	if show.exit != 2 {
		t.Fatalf("a linked key: exit %d; stdout=%s stderr=%s", show.exit, show.stdout, show.stderr)
	}
	if got := requests(); got != 0 {
		t.Fatalf("%d requests were sent before the linked key was refused", got)
	}
}

// unconfirmedHome is a member home whose team key is unconfirmed, so the team
// client would reconfirm it at the registry, with a counting registry and
// service; requests counts what reached either.
func unconfirmedHome(t *testing.T, ctx context.Context, w *teamWorld) (standinghome.Home, ed25519.PrivateKey, func() int32) {
	t.Helper()
	registry, registryRequests := countingServer(t)
	service, serviceRequests := countingServer(t)
	key := newKey(t)
	cert := w.admit(t, ctx, "alice", key)
	home := boundMember(t, w, "alice", key, cert, service.URL)
	state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil {
		t.Fatal(err)
	}
	state.Memberships[0].RegistryURL = registry.URL
	state.Memberships[0].TeamKey = &awid.TeamKeyEvidence{DIDKey: cert.TeamDIDKey, State: awid.TeamKeyUnconfirmed}
	if err := awconfig.SaveTeamStateToIdentityHome(home.Root, state); err != nil {
		t.Fatal(err)
	}
	return home, key, func() int32 { return registryRequests.Load() + serviceRequests.Load() }
}

// A keyring whose assertion is for another identity, or carries a bad
// signature, is refused before any request, with an unconfirmed team key that
// would otherwise send the reconfirmation first.
func TestMailShowRefusesAWrongAssertionBeforeReconfirmation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)

	home, _, requests := unconfirmedHome(t, ctx, w)
	stranger := newKey(t)
	addKey(t, ctx, home, stranger)
	show := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", home.Root, "--team", w.teamID, "mail", "show", "--message-id", "m-1", "--json")
	if show.exit != 2 || requests() != 0 {
		t.Fatalf("another identity's assertion: exit %d, %d requests; stdout=%s", show.exit, requests(), show.stdout)
	}
}

// The same, for an assertion with the right identity and key whose signature
// does not verify.
func TestMailShowRefusesABadAssertionSignatureBeforeReconfirmation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)

	home, key, requests := unconfirmedHome(t, ctx, w)
	addKey(t, ctx, home, key)
	state, err := awconfig.LoadEncryptionKeyStateFrom(filepath.Join(home.Root, standinghome.KeyringFile))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home.Root, state.ActiveRecord().AssertionPath)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var assertion awid.EncryptionKeyAssertion
	if err := json.Unmarshal(data, &assertion); err != nil {
		t.Fatal(err)
	}
	assertion.Signature = strings.Repeat("A", len(assertion.Signature))
	tampered, err := json.Marshal(assertion)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	show := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", home.Root, "--team", w.teamID, "mail", "show", "--message-id", "m-1", "--json")
	if show.exit != 2 || requests() != 0 {
		t.Fatalf("a bad assertion signature: exit %d, %d requests; stdout=%s", show.exit, requests(), show.stdout)
	}
}

// addKey adds key's encryption key to the home's keyring, as aw's writer does.
func addKey(t *testing.T, ctx context.Context, home standinghome.Home, key ed25519.PrivateKey) {
	t.Helper()
	if _, err := standinghome.AddEncryptionKey(ctx, home.Root, key, standinghome.Bound{DIDKey: didOf(key)}, time.Now); err != nil {
		t.Fatal(err)
	}
}

// mail show --conversation-id is aw's: the conversation's messages, oldest
// first, windowed by --limit; at the limit, aw's notice goes to stderr so the
// JSON stays clean. --newest N is the newest N of the whole conversation,
// still oldest first, with has_more when older ones exist. The two selectors
// are exclusive. An unknown conversation is refused.
func TestMailShowReadsAConversation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := member(t, ctx, w, "alice")
	_, _, bob := member(t, ctx, w, "bob")
	first, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "thread", Body: "one"})
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"two", "three"} {
		if _, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ConversationID: first.ConversationID, Body: body}); err != nil {
			t.Fatal(err)
		}
	}
	show := func(args ...string) awebRun {
		full := append([]string{"--identity-home", alice.Root, "--team", w.teamID, "mail", "show"}, args...)
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil, append(full, "--json")...)
	}
	bodies := func(r awebRun) []string {
		var answer mailShowAnswer
		if r.exit != 0 || json.Unmarshal(r.stdout, &answer) != nil {
			t.Fatalf("exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
		}
		var out []string
		for _, m := range answer.Messages {
			out = append(out, m.Body)
		}
		return out
	}

	whole := show("--conversation-id", first.ConversationID)
	if got := bodies(whole); strings.Join(got, ",") != "one,two,three" || strings.Contains(string(whole.stderr), "NOTE") {
		t.Fatalf("the whole conversation: %v; stderr=%s", got, whole.stderr)
	}
	window := show("--conversation-id", first.ConversationID, "--limit", "2")
	if got := bodies(window); strings.Join(got, ",") != "one,two" || !strings.Contains(string(window.stderr), "OLDEST 2") {
		t.Fatalf("a window of two: %v; stderr=%s", got, window.stderr)
	}
	hasMore := func(r awebRun) bool {
		var answer struct {
			HasMore bool `json:"has_more"`
		}
		if err := json.Unmarshal(r.stdout, &answer); err != nil {
			t.Fatal(err)
		}
		return answer.HasMore
	}
	newest := show("--conversation-id", first.ConversationID, "--newest", "2")
	if got := bodies(newest); strings.Join(got, ",") != "two,three" || !hasMore(newest) || !strings.Contains(string(newest.stderr), "NEWEST 2 messages") {
		t.Fatalf("the newest two: %v, has_more %v; stderr=%s", got, hasMore(newest), newest.stderr)
	}
	all := show("--conversation-id", first.ConversationID, "--newest", "5")
	if got := bodies(all); strings.Join(got, ",") != "one,two,three" || hasMore(all) || strings.Contains(string(all.stderr), "NOTE") {
		t.Fatalf("the newest five of three: %v, has_more %v; stderr=%s", got, hasMore(all), all.stderr)
	}
	if r := show("--conversation-id", first.ConversationID, "--message-id", first.MessageID); r.exit != 2 || !strings.Contains(string(r.stdout), "mutually exclusive") {
		t.Fatalf("both selectors: exit %d; stdout=%s", r.exit, r.stdout)
	}
	missing := "00000000-0000-4000-8000-000000000000"
	for _, args := range [][]string{{"--conversation-id", missing}, {"--conversation-id", missing, "--newest", "2"}} {
		if r := show(args...); r.exit != 2 || !strings.Contains(string(r.stdout), missing) {
			t.Fatalf("an unknown conversation, %v: exit %d; stdout=%s", args, r.exit, r.stdout)
		}
	}
}

// mail inbox --count-only is aw's: it counts all unread mail without
// acknowledging any, refuses the listing flags it cannot honour, and the count
// falls as mail is acknowledged elsewhere.
func TestMailInboxCountsUnreadMailWithoutAcknowledging(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, aliceClient := member(t, ctx, w, "alice")
	_, _, bob := member(t, ctx, w, "bob")
	var ids []string
	for _, body := range []string{"one", "two", "three"} {
		sent, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: body, Body: body})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, sent.MessageID)
	}
	count := func() int {
		r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
			"--identity-home", alice.Root, "--team", w.teamID, "mail", "inbox", "--count-only", "--json")
		var answer struct {
			UnreadCount *int `json:"unread_count"`
		}
		if r.exit != 0 || json.Unmarshal(r.stdout, &answer) != nil || answer.UnreadCount == nil {
			t.Fatalf("mail inbox --count-only: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
		}
		return *answer.UnreadCount
	}
	if got := count(); got != 3 {
		t.Fatalf("unread count %d, want 3", got)
	}
	if got := count(); got != 3 {
		t.Fatalf("counting acknowledged mail: the count is now %d", got)
	}
	if _, err := aliceClient.AckMessage(ctx, ids[0]); err != nil {
		t.Fatal(err)
	}
	if got := count(); got != 2 {
		t.Fatalf("unread count %d after one acknowledgement, want 2", got)
	}
	for _, flag := range [][]string{{"--show-all"}, {"--limit", "5"}, {"--cursor", "c"}} {
		args := append([]string{"--identity-home", alice.Root, "--team", w.teamID, "mail", "inbox", "--count-only"}, flag...)
		r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil, append(args, "--json")...)
		if r.exit != 2 || !strings.Contains(string(r.stdout), "--count-only counts") {
			t.Fatalf("%v: exit %d; stdout=%s", flag, r.exit, r.stdout)
		}
	}
}

// mail threads is aw's: each mail conversation with its title, the first
// message's subject, read from that message when it is encrypted; and listing
// marks nothing read.
func TestMailThreadsListsConversationsWithTheirTitles(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, aliceClient := keyedMember(t, ctx, w, "alice")
	_, _, bob := keyedMember(t, ctx, w, "bob")
	plain, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "open plans", Body: "plain"})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "sealed plans", Body: "secret", EncryptE2EE: true})
	if err != nil {
		t.Fatal(err)
	}

	r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "threads", "--json")
	var answer struct {
		Conversations []struct {
			ConversationID string `json:"conversation_id"`
			Title          string `json:"title"`
			UnreadCount    int    `json:"unread_count"`
		} `json:"conversations"`
	}
	if r.exit != 0 || json.Unmarshal(r.stdout, &answer) != nil {
		t.Fatalf("mail threads: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	titles := map[string]string{}
	for _, thread := range answer.Conversations {
		titles[thread.ConversationID] = thread.Title
	}
	if titles[plain.ConversationID] != "open plans" || titles[sealed.ConversationID] != "sealed plans" {
		t.Fatalf("thread titles %v", titles)
	}
	unread, err := aliceClient.Inbox(ctx, awid.InboxParams{UnreadOnly: true, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(unread.Messages) != 2 {
		t.Fatalf("listing threads acknowledged mail: %d unread remain", len(unread.Messages))
	}
}

// inboxAnswer is aw's InboxResponse as mail inbox lists it.
type inboxAnswer struct {
	Messages []struct {
		MessageID    string `json:"message_id"`
		Body         string `json:"body"`
		DecryptError string `json:"decrypt_error"`
	} `json:"messages"`
	HasMore    bool   `json:"has_more"`
	NextCursor string `json:"next_cursor"`
}

// mail inbox is aw's listing: it shows unread mail a page at a time,
// continuing by --cursor, and acknowledges what it showed; --show-all lists
// read mail too; an undecryptable message presented nothing, so it stays
// unread.
func TestMailInboxListsAndAcknowledgesWhatItShows(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := keyedMember(t, ctx, w, "alice")
	_, _, bob := keyedMember(t, ctx, w, "bob")
	for _, body := range []string{"one", "two", "three"} {
		if _, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: body, Body: body}); err != nil {
			t.Fatal(err)
		}
	}
	inbox := func(args ...string) inboxAnswer {
		full := append([]string{"--identity-home", alice.Root, "--team", w.teamID, "mail", "inbox"}, args...)
		r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil, append(full, "--json")...)
		var answer inboxAnswer
		if r.exit != 0 || json.Unmarshal(r.stdout, &answer) != nil {
			t.Fatalf("mail inbox %v: exit %d; stdout=%s stderr=%s", args, r.exit, r.stdout, r.stderr)
		}
		return answer
	}
	unread := func() int {
		r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
			"--identity-home", alice.Root, "--team", w.teamID, "mail", "inbox", "--count-only", "--json")
		var answer struct {
			UnreadCount int `json:"unread_count"`
		}
		if r.exit != 0 || json.Unmarshal(r.stdout, &answer) != nil {
			t.Fatalf("count: exit %d; stdout=%s", r.exit, r.stdout)
		}
		return answer.UnreadCount
	}

	first := inbox("--limit", "2")
	if len(first.Messages) != 2 || !first.HasMore || first.NextCursor == "" {
		t.Fatalf("a page of two: %+v", first)
	}
	if got := unread(); got != 1 {
		t.Fatalf("after a page of two, %d unread, want 1", got)
	}
	rest := inbox("--limit", "2", "--cursor", first.NextCursor)
	if len(rest.Messages) != 1 || rest.HasMore {
		t.Fatalf("the continuation: %+v", rest)
	}
	if got := unread(); got != 0 {
		t.Fatalf("after listing everything, %d unread", got)
	}
	if all := inbox("--show-all"); len(all.Messages) != 3 {
		t.Fatalf("--show-all lists %d messages, want 3", len(all.Messages))
	}

	// With its keyring gone, alice cannot open new encrypted mail: the listing
	// shows its placeholder and leaves it unread.
	if _, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "sealed", Body: "secret", EncryptE2EE: true}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(alice.Root, standinghome.KeyringFile)); err != nil {
		t.Fatal(err)
	}
	sealed := inbox()
	if len(sealed.Messages) != 1 || sealed.Messages[0].DecryptError == "" {
		t.Fatalf("the sealed message listed as %+v", sealed)
	}
	if got := unread(); got != 1 {
		t.Fatalf("the undecryptable message was acknowledged: %d unread", got)
	}
}

// mail show's text ends with aw's reply hint, naming this client's mail reply
// with the mailbox selection show was given, and the hint's command line, run
// as printed from another directory, replies from that mailbox
// (aweb-expert-reviewer's return of PR 565, item 2).
func TestMailShowTextNamesHowToReply(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := member(t, ctx, w, "alice")
	_, _, bob := member(t, ctx, w, "bob")
	sent, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "s", Body: "hello"})
	if err != nil {
		t.Fatal(err)
	}
	show := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "show", "--message-id", sent.MessageID)
	hint := "  aweb mail reply --team " + shellQuoteIfNeeded(w.teamID) + " --identity-home " + shellQuoteIfNeeded(alice.Root) + " " + sent.MessageID + " --body-file FILE"
	if show.exit != 0 || !strings.Contains(string(show.stdout), "\n"+hint+"\n") {
		t.Fatalf("mail show text: exit %d; stdout=%s\nwant the line %q", show.exit, show.stdout, hint)
	}
	words, err := shellWords(strings.Replace(strings.TrimPrefix(hint, "  aweb "), "FILE", shellQuoteIfNeeded(bodyFile(t, "thanks")), 1))
	if err != nil {
		t.Fatal(err)
	}
	reply := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil, append(words, "--json")...)
	if reply.exit != 0 {
		t.Fatalf("the hinted command: exit %d; stdout=%s stderr=%s", reply.exit, reply.stdout, reply.stderr)
	}
}

// inboxWorld is alice, with three plaintext messages from bob in her inbox,
// and the built binary.
func inboxWorld(t *testing.T, ctx context.Context) (bin string, w *teamWorld, alice standinghome.Home, sent []string) {
	t.Helper()
	bin = buildAweb(t, ctx)
	w = newTeamWorld(t, ctx)
	alice, _, _ = member(t, ctx, w, "alice")
	_, _, bob := member(t, ctx, w, "bob")
	for _, body := range []string{"one", "two", "three"} {
		message, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: body, Body: body})
		if err != nil {
			t.Fatal(err)
		}
		sent = append(sent, message.MessageID)
	}
	return bin, w, alice, sent
}

func unreadCount(t *testing.T, ctx context.Context, bin string, w *teamWorld, home standinghome.Home) int {
	t.Helper()
	r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", home.Root, "--team", w.teamID, "mail", "inbox", "--count-only", "--json")
	var answer struct {
		UnreadCount int `json:"unread_count"`
	}
	if r.exit != 0 || json.Unmarshal(r.stdout, &answer) != nil {
		t.Fatalf("count: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	return answer.UnreadCount
}

// As aw's, --count-only given at all, even as false, takes no listing flag:
// the combination is refused before the inbox is read, and nothing is
// acknowledged.
func TestMailInboxRefusesCountOnlyWithListingFlagsWhateverItsValue(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin, w, alice, _ := inboxWorld(t, ctx)
	for _, value := range []string{"--count-only", "--count-only=false"} {
		r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
			"--identity-home", alice.Root, "--team", w.teamID, "mail", "inbox", value, "--limit", "2", "--json")
		if r.exit != 2 || !strings.Contains(string(r.stdout)+string(r.stderr), "cannot be combined with --limit") {
			t.Fatalf("%s --limit 2: exit %d; stdout=%s stderr=%s", value, r.exit, r.stdout, r.stderr)
		}
	}
	if got := unreadCount(t, ctx, bin, w, alice); got != 3 {
		t.Fatalf("the refused listings acknowledged mail: %d unread", got)
	}
}

// As aw's, the listing presents before it acknowledges: when its output
// cannot be written, in text or JSON, the command fails and every message
// stays unread (aw's TestAwMailInboxDoesNotAcknowledgeWhenPresentationFails,
// here on the real service).
func TestMailInboxAcknowledgesNothingWhenPresentationFails(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin, w, alice, _ := inboxWorld(t, ctx)
	for _, extra := range [][]string{nil, {"--json"}} {
		readEnd, writeEnd, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := readEnd.Close(); err != nil {
			t.Fatal(err)
		}
		dir := canonicalDir(t)
		args := append([]string{"--identity-home", alice.Root, "--team", w.teamID, "mail", "inbox"}, extra...)
		run := exec.CommandContext(ctx, bin, args...)
		run.Dir = dir
		run.Env = append(callerEnvironment(), "HOME="+dir, "XDG_CONFIG_HOME="+dir, "XDG_STATE_HOME="+dir, "AWEB_URL=http://127.0.0.1:1", "AWID_REGISTRY_URL=http://127.0.0.1:1")
		run.Stdout = writeEnd
		var stderr strings.Builder
		run.Stderr = &stderr
		runErr := run.Run()
		_ = writeEnd.Close()
		if runErr == nil {
			t.Fatalf("%v: the listing succeeded although its output could not be written; stderr=%s", extra, stderr.String())
		}
		if got := unreadCount(t, ctx, bin, w, alice); got != 3 {
			t.Fatalf("%v: mail was acknowledged although it was never presented: %d unread", extra, got)
		}
	}
}

// The cursor continues the same listing without overlap: two --show-all pages
// of two over three messages, which listing does not remove from the
// selection, give each message once, newest first.
func TestMailInboxCursorContinuesWithoutOverlap(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin, w, alice, sent := inboxWorld(t, ctx)
	page := func(args ...string) inboxAnswer {
		full := append([]string{"--identity-home", alice.Root, "--team", w.teamID, "mail", "inbox", "--show-all", "--limit", "2"}, args...)
		r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil, append(full, "--json")...)
		var answer inboxAnswer
		if r.exit != 0 || json.Unmarshal(r.stdout, &answer) != nil {
			t.Fatalf("mail inbox %v: exit %d; stdout=%s stderr=%s", args, r.exit, r.stdout, r.stderr)
		}
		return answer
	}
	first := page()
	if len(first.Messages) != 2 || !first.HasMore || first.NextCursor == "" {
		t.Fatalf("the first page: %+v", first)
	}
	second := page("--cursor", first.NextCursor)
	var listed []string
	for _, m := range append(first.Messages, second.Messages...) {
		listed = append(listed, m.MessageID)
	}
	want := []string{sent[2], sent[1], sent[0]}
	if strings.Join(listed, ",") != strings.Join(want, ",") || second.HasMore {
		t.Fatalf("the pages listed %v (more: %v), want %v", listed, second.HasMore, want)
	}
}

// mail ack is aw's (cli/go/cmd/aw/mail.go:927-949; TestAwMailAckByMessageIDJSON,
// cmd/aw/mail_test.go:1220): the recipient marks one exact message read
// (messaging-contract-matrix.md:130-138). A repeat changes nothing, keeping
// the first read time; the sender's own message is the service's 404, and
// stays unread.
func TestMailAckMarksOneReceivedMessageReadOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, aliceClient := member(t, ctx, w, "alice")
	bobHome, _, bob := member(t, ctx, w, "bob")
	var ids []string
	for _, body := range []string{"one", "two"} {
		sent, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: body, Body: body})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, sent.MessageID)
	}
	readAt := func(id string) string {
		shown, err := aliceClient.Message(ctx, id)
		if err != nil || shown == nil || len(shown.Messages) != 1 {
			t.Fatalf("read %s: %v %+v", id, err, shown)
		}
		if shown.Messages[0].ReadAt == nil {
			return ""
		}
		return *shown.Messages[0].ReadAt
	}
	ack := func(home standinghome.Home, id string) awebRun {
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
			"--identity-home", home.Root, "--team", w.teamID, "mail", "ack", id, "--json")
	}

	r := ack(alice, ids[0])
	var answered awid.AckResponse
	if r.exit != 0 || json.Unmarshal(r.stdout, &answered) != nil || answered.MessageID != ids[0] || answered.AcknowledgedAt == "" {
		t.Fatalf("mail ack: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	first := readAt(ids[0])
	if first == "" || readAt(ids[1]) != "" {
		t.Fatalf("after one ack: read_at %q and %q", first, readAt(ids[1]))
	}
	if got := unreadCount(t, ctx, bin, w, alice); got != 1 {
		t.Fatalf("unread count %d after one ack, want 1", got)
	}

	if r := ack(alice, ids[0]); r.exit != 0 {
		t.Fatalf("repeat ack: exit %d; stdout=%s", r.exit, r.stdout)
	}
	if again := readAt(ids[0]); again != first {
		t.Fatalf("a repeat ack moved read_at from %q to %q", first, again)
	}

	r = ack(bobHome, ids[1])
	var refused struct {
		Error struct {
			HTTPStatus int `json:"http_status"`
		} `json:"error"`
	}
	if r.exit != 2 || json.Unmarshal(r.stdout, &refused) != nil || refused.Error.HTTPStatus != 404 {
		t.Fatalf("the sender's ack: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	if readAt(ids[1]) != "" {
		t.Fatal("the sender's refused ack marked the message read")
	}

	if r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "ack", "--json"); r.exit == 0 {
		t.Fatalf("mail ack with no id: exit 0; stdout=%s", r.stdout)
	}
}
