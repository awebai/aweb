package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// chatOfSeveral is a team whose members talk in chats of several.
type chatOfSeveral struct {
	*teamWorld
	homes map[string]standinghome.Home
}

func newChatOfSeveral(t *testing.T, ctx context.Context) chatOfSeveral {
	t.Helper()
	return chatOfSeveralIn(t, newTeamWorld(t, ctx))
}

func chatOfSeveralIn(t *testing.T, team *teamWorld) chatOfSeveral {
	t.Helper()
	w := chatOfSeveral{team, map[string]standinghome.Home{}}
	t.Setenv("HOME", canonicalDir(t))
	previous := teamServiceResolver
	teamServiceResolver = w.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previous })
	return w
}

func (w chatOfSeveral) join(t *testing.T, name string, home standinghome.Home) {
	t.Helper()
	w.homes[name] = home
	if r := w.run(t, name, "id", "encryption-key", "setup"); r.exit != 0 {
		t.Fatalf("%s: %s", name, r.stderr)
	}
}

func (w chatOfSeveral) run(t *testing.T, name string, args ...string) commandRun {
	t.Helper()
	return runCommandLine(t, w.stack.TXTResolver(), w.homes[name].Root, append([]string{"--team", w.teamID}, args...)...)
}

// start makes the chat of the members, the first of them its starter. No
// command does that; a program does it with the client.
func (w chatOfSeveral) start(t *testing.T, ctx context.Context, encrypted bool, members ...string) string {
	t.Helper()
	starter, _, err := newTeamClient(ctx, w.homes[members[0]], "")
	if err != nil {
		t.Fatal(err)
	}
	if encrypted {
		key, err := standinghome.LoadActiveEncryptionKey(w.homes[members[0]].Root)
		if err != nil {
			t.Fatal(err)
		}
		starter.SetE2EEKey(key.Assertion, key.Private)
	}
	chat, err := starter.ChatCreateSession(ctx, &awid.ChatCreateSessionRequest{ToAliases: members[1:], Message: "started", EncryptE2EE: encrypted})
	if err != nil {
		t.Fatalf("start %v: %v", members, err)
	}
	return chat.SessionID
}

// goesOn has writer write body, and every member read it.
func (w chatOfSeveral) goesOn(t *testing.T, session, writer, body string, members ...string) {
	t.Helper()
	if r := w.run(t, writer, "chat", "send", "--session-id", session, "--body", body); r.exit != 0 {
		t.Errorf("%s cannot go on: exit %d %s%s", writer, r.exit, r.stdout, r.stderr)
		return
	}
	for _, reader := range members {
		w.reads(t, session, reader, body)
	}
}

func (w chatOfSeveral) history(t *testing.T, session, reader, body string) (verified bool, answer commandRun) {
	t.Helper()
	answer = w.run(t, reader, "chat", "history", "--session-id", session)
	var history struct {
		Messages []awid.ChatMessage `json:"messages"`
	}
	if answer.exit != 0 || json.Unmarshal(answer.stdout, &history) != nil {
		return false, answer
	}
	for _, message := range history.Messages {
		if message.Body == body {
			return message.VerificationStatus == awid.Verified, answer
		}
	}
	return false, answer
}

func (w chatOfSeveral) reads(t *testing.T, session, reader, body string) {
	t.Helper()
	if verified, r := w.history(t, session, reader, body); !verified {
		t.Errorf("%s does not read %q as verified: exit %d %s%s", reader, body, r.exit, r.stdout, r.stderr)
	}
}

// Every member of a chat of several can go on writing in it, and the others
// read it, whichever of them have an address or a permanent ID. Each command
// starts anew, with nothing but its home.
func TestAChatOfSeveralIsContinuedByEachMember(t *testing.T) {
	for name, tc := range map[string]struct {
		encrypted bool
		members   []string
		// refused are the writers who cannot encrypt to the others: a permanent
		// ID with no address has no key to be found by.
		refused string
	}{
		"plain, none has an address":             {members: []string{"local-1", "local-2", "local-3"}},
		"plain, one has":                         {members: []string{"addressed-1", "local-1", "local-2"}},
		"plain, two have":                        {members: []string{"addressed-1", "addressed-2", "local-1"}},
		"plain, one has a permanent ID only":     {members: []string{"addressless", "addressed-1", "local-1"}},
		"encrypted, none has an address":         {encrypted: true, members: []string{"local-1", "local-2", "local-3"}},
		"encrypted, one has":                     {encrypted: true, members: []string{"addressed-1", "local-1", "local-2"}},
		"encrypted, two have":                    {encrypted: true, members: []string{"addressed-1", "addressed-2", "local-1"}},
		"encrypted, one has a permanent ID only": {encrypted: true, members: []string{"addressless", "local-1", "local-2"}, refused: "local-1 local-2"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
			defer cancel()
			w := newChatOfSeveral(t, ctx)
			for _, name := range tc.members {
				var home standinghome.Home
				switch {
				case strings.HasPrefix(name, "local"):
					home, _, _ = member(t, ctx, w.teamWorld, name)
				case name == "addressless":
					home, _, _ = registeredMemberAt(t, ctx, w.teamWorld, name, "agent", nil, "")
				default:
					home, _, _ = registeredMember(t, ctx, w.teamWorld, name, "agent")
				}
				w.join(t, name, home)
			}
			session := w.start(t, ctx, tc.encrypted, tc.members...)
			for _, writer := range tc.members {
				if strings.Contains(tc.refused, writer) {
					r := w.run(t, writer, "chat", "send", "--session-id", session, "--body", "not sent")
					if r.exit == 0 || !strings.Contains(string(r.stderr), "has no address for AWID E2E key discovery") {
						t.Errorf("%s: exit %d %s%s", writer, r.exit, r.stdout, r.stderr)
					}
					continue
				}
				w.goesOn(t, session, writer, "from "+writer, tc.members...)
			}
		})
	}
}

// A member who has replaced their signing key since the chat began is still
// that member: the others go on writing to them, and they read it and answer
// with the new key. (An encrypted message waits until they have connected again:
// until then the service knows them by the old key and refuses it.)
func TestAChatOfSeveralGoesOnAfterAMemberReplacesTheirKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	w := newChatOfSeveral(t, ctx)
	pat, patKey, _ := registeredMember(t, ctx, w.teamWorld, "pat", "agent")
	bob, _, _ := member(t, ctx, w.teamWorld, "bob")
	carol, _, _ := member(t, ctx, w.teamWorld, "carol")
	w.join(t, "pat", pat)
	w.join(t, "bob", bob)
	w.join(t, "carol", carol)
	session := w.start(t, ctx, false, "bob", "carol", "pat")
	w.goesOn(t, session, "carol", "before the change", "bob", "carol", "pat")

	key := rotateIdentityKey(t, ctx, w.teamWorld, pat, patKey, "pat")
	patID := awid.ComputeStableID(patKey.Public().(ed25519.PublicKey))
	w.goesOn(t, session, "bob", "from bob after", "bob", "carol")
	w.goesOn(t, session, "carol", "from carol after", "bob", "carol")

	renewed, err := awid.NewWithIdentity(w.stack.ServerURL, key, didOf(key))
	if err != nil {
		t.Fatal(err)
	}
	renewed.SetStableID(patID)
	renewed.SetAddress(w.domain + "/pat")
	// The service keeps the status of pat's ID, read under the first
	// key, for 60 seconds (TestMailReplyContinuesAfterTheIdentityKeyRotates).
	var history *awid.ChatHistoryResponse
	for until := time.Now().Add(90 * time.Second); ; time.Sleep(time.Second) {
		if history, err = renewed.ChatHistory(ctx, awid.ChatHistoryParams{SessionID: session, Limit: 20}); err == nil {
			break
		} else if time.Now().After(until) {
			t.Fatalf("the service does not take pat's new key: %v", err)
		}
	}
	var bodies []string
	for _, message := range history.Messages {
		bodies = append(bodies, message.Body)
	}
	for _, want := range []string{"from bob after", "from carol after"} {
		if !slices.Contains(bodies, want) {
			t.Errorf("pat does not read %q with the new key: %q", want, bodies)
		}
	}
	if _, err := renewed.ChatSendMessage(ctx, session, &awid.ChatSendMessageRequest{Body: "from pat after"}); err != nil {
		t.Fatalf("pat does not go on with the new key: %v", err)
	}
	w.reads(t, session, "bob", "from pat after")
	w.reads(t, session, "carol", "from pat after")
}

// A seat that may send in chats and not read them goes on writing in one of
// several, signed through its resident's custody, and learns nothing that is
// said there.
func TestASeatThatOnlySendsGoesOnInAChatOfSeveral(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)
	bin := buildAweb(t, ctx)
	w := newServiceTeam(t, ctx).teamWorld
	resident, _, _ := registeredMember(t, ctx, w, "resident", "agent")
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(resident.Root, "identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	identity.Custody, identity.IdentityScope = awid.CustodySelf, awid.IdentityModeGlobal
	writeIdentity(t, resident.Root, *identity)
	_, _, bob := member(t, ctx, w, "bob")
	_, _, carol := member(t, ctx, w, "carol")

	custody := grantCustodyFixtureHome(t, resident)
	seat := seatPath(t)
	if _, err := executeGrantMint(ctx, resident, w.teamID, grantMintRequest{
		Scopes: []string{"chat.send"}, TTL: 5 * time.Minute, Out: seat, CustodySocket: awconfig.CustodySocketPath(custody),
	}, w.stack.TXTResolver()); err != nil {
		t.Fatal(err)
	}
	startGrantCustodyFixture(t, ctx, buildGrantCustodyFixture(t, ctx), custody, w.stack.ServerURL)
	run := func(args ...string) awebRun {
		t.Helper()
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:9", nil,
			append([]string{"--identity-home", seat, "--team", w.teamID, "--json"}, args...)...)
	}

	chat, err := bob.ChatCreateSession(ctx, &awid.ChatCreateSessionRequest{ToAliases: []string{"carol", "resident"}, Message: "what next?"})
	if err != nil {
		t.Fatal(err)
	}
	if r := run("chat", "send", "--session-id", chat.SessionID, "--body", "from the seat", "--plaintext"); r.exit != 0 {
		t.Fatalf("the seat cannot send: exit %d %s%s", r.exit, r.stdout, r.stderr)
	}
	history, err := carol.ChatHistory(ctx, awid.ChatHistoryParams{SessionID: chat.SessionID, Limit: 10})
	if err != nil || len(history.Messages) != 2 || history.Messages[1].Body != "from the seat" {
		t.Fatalf("carol reads %+v %v", history, err)
	}
	var signed awid.MessageEnvelope
	if err := json.Unmarshal([]byte(history.Messages[1].SignedPayload), &signed); err != nil || strings.Count(signed.To, "did:") != 2 {
		t.Fatalf("signed for %q %v, want bob and carol", signed.To, err)
	}
	if r := run("chat", "history", "--session-id", chat.SessionID); r.exit == 0 || strings.Contains(string(r.stdout), "what next?") {
		t.Fatalf("the seat reads the chat: %s", r.stdout)
	}
}

// Nothing plain goes into an encrypted chat that nobody asked for: a seat that
// may only send is told that the chat is encrypted, and seals its words
// through its resident's custody. One that cannot seal them is refused, unless
// it says --plaintext, as for mail.
func TestASeatThatOnlySendsKeepsAnEncryptedChatEncrypted(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)
	w := chatOfSeveralIn(t, newServiceTeam(t, ctx).teamWorld)
	bin := buildAweb(t, ctx)
	resident, _, _ := registeredMember(t, ctx, w.teamWorld, "resident", "agent")
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(resident.Root, "identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	identity.Custody, identity.IdentityScope = awid.CustodySelf, awid.IdentityModeGlobal
	writeIdentity(t, resident.Root, *identity)
	w.join(t, "resident", resident)
	bob, _, _ := member(t, ctx, w.teamWorld, "bob")
	carol, _, _ := member(t, ctx, w.teamWorld, "carol")
	w.join(t, "bob", bob)
	w.join(t, "carol", carol)

	custody := grantCustodyFixtureHome(t, resident)
	mint := func(socket string) string {
		t.Helper()
		seat := seatPath(t)
		if _, err := executeGrantMint(ctx, resident, w.teamID, grantMintRequest{
			Scopes: []string{"chat.send"}, TTL: 5 * time.Minute, Out: seat, CustodySocket: socket,
		}, w.stack.TXTResolver()); err != nil {
			t.Fatal(err)
		}
		return seat
	}
	sealing, bare := mint(awconfig.CustodySocketPath(custody)), mint("")
	startGrantCustodyFixture(t, ctx, buildGrantCustodyFixture(t, ctx), custody, w.stack.ServerURL)
	session := w.start(t, ctx, true, "bob", "carol", "resident")
	send := func(seat, body string, more ...string) awebRun {
		t.Helper()
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:9", nil,
			append([]string{"--identity-home", seat, "--team", w.teamID, "--json", "chat", "send", "--session-id", session, "--body", body}, more...)...)
	}

	if r := send(sealing, "sealed by the seat"); r.exit != 0 {
		t.Errorf("the seat with custody cannot go on: exit %d %s%s", r.exit, r.stdout, r.stderr)
	}
	if r := send(bare, "not sent"); r.exit == 0 || !strings.Contains(string(r.stdout), `"code":"encrypted_conversation_needs_key"`) {
		t.Errorf("the seat without custody: exit %d %s%s", r.exit, r.stdout, r.stderr)
	}
	if r := send(bare, "plain on purpose", "--plaintext"); r.exit != 0 {
		t.Errorf("--plaintext: exit %d %s%s", r.exit, r.stdout, r.stderr)
	}

	_, answer := w.history(t, session, "bob", "")
	var history awid.ChatHistoryResponse
	if err := json.Unmarshal(answer.stdout, &history); err != nil {
		t.Fatalf("%s%s", answer.stdout, answer.stderr)
	}
	got := map[string]string{}
	for _, message := range history.Messages {
		got[message.Body] = message.ContentMode
	}
	want := map[string]string{
		"started":            awid.ContentModeEncryptedV2,
		"sealed by the seat": awid.ContentModeEncryptedV2,
		"plain on purpose":   awid.ContentModeLegacyPlaintextV1,
	}
	if !maps.Equal(got, want) {
		t.Fatalf("the chat holds %v, want %v", got, want)
	}
}
