package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
)

// mintReadingSeat has a person mint a grant with the scopes that a service takes,
// for a session key of its own, and gives the seat as `aweb id grant seat`
// reads it. revoke is the person's revocation of that grant.
func mintReadingSeat(t *testing.T, ctx context.Context, personID, domain, alias, teamID string) (seat map[string]any, revoke func()) {
	t.Helper()
	return mintReadingSeatFor(t, ctx, personID, domain, alias, teamID, 600)
}

// mintReadingSeatFor is mintReadingSeat for a grant that ends after seconds.
func mintReadingSeatFor(t *testing.T, ctx context.Context, personID, domain, alias, teamID string, seconds int) (seat map[string]any, revoke func()) {
	t.Helper()
	selected := &personSelection{ID: personID, Domain: domain, Show: &bytes.Buffer{}}
	personAt(selected)
	retainSelection(selected)
	own, err := personMessaging(ctx, selected, teamID, "mint a reading grant")
	if err != nil {
		t.Fatalf("%s's client: %v", alias, err)
	}
	defer own.Close()
	public, session, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scopes := []string{"mail.read", "events.read", "contacts.read"}
	grant, err := own.Client.MintIdentityGrant(ctx, &aweb.IdentityGrantMintRequest{
		GrantDIDKey: awid.ComputeDIDKey(public), Scopes: scopes, TTLSeconds: seconds, Label: "https://service.test",
	})
	if err != nil {
		t.Fatalf("%s mints: %v", alias, err)
	}
	seat = map[string]any{
		"v": 1, "grant_id": grant.GrantID, "team_id": teamID, "aweb_url": own.Service.Base,
		"registry_url": own.Service.Registry, "identity_registry_url": own.Service.IdentityRegistry,
		"expires_at": grant.ExpiresAt, "scopes": scopes,
		"subject":     map[string]any{"did_aw": personID, "did_key": own.DID(), "alias": alias, "kind": "human"},
		"session_key": base64.RawStdEncoding.EncodeToString(session.Seed()),
	}
	return seat, func() {
		t.Helper()
		again := &personSelection{ID: personID, Domain: domain, Show: &bytes.Buffer{}}
		personAt(again)
		retainSelection(again)
		own, err := personMessaging(ctx, again, teamID, "revoke a reading grant")
		if err != nil {
			t.Fatalf("%s's client: %v", alias, err)
		}
		defer own.Close()
		if err := own.Client.RevokeIdentityGrant(ctx, grant.GrantID); err != nil {
			t.Fatalf("%s revokes: %v", alias, err)
		}
	}
}

// A person lets a service read their mail with a grant (docs/identity.md, "A
// grant held by a service"). The holder of the grant's session key writes a
// seat with `aweb id grant seat`, and the client runs from it as the person:
// the same lines as the person's own `aweb mail sync`, the same state of a
// thread, and no mail sent. Real service and registry.
func TestMailSyncFromAPersonsGrantSeatReadsAsThePerson(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	every := mailSyncEvery
	mailSyncEvery = 200 * time.Millisecond
	t.Cleanup(func() { mailSyncEvery = every })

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
	sends := func(what string, args ...string) (messageID, conversationID string) {
		t.Helper()
		out := run(args...)
		var answer map[string]any
		if err := json.Unmarshal(out.stdout, &answer); err != nil || out.exit != 0 {
			t.Fatalf("%s: exit %d, %s %s", what, out.exit, out.stdout, out.stderr)
		}
		messageID, _ = answer["message_id"].(string)
		conversationID, _ = answer["conversation_id"].(string)
		return messageID, conversationID
	}
	a1, threadA := sends("Bob's mail", append([]string{"mail", "send", "--to", "founder", "--subject", "First matter", "--body", "From Bob"}, asBob...)...)
	a2, _ := sends("the founder's reply", append([]string{"mail", "reply", a1, "--body", "From the founder"}, asFounder...)...)

	// The founder mints a reading grant for a session key she does not hold,
	// and the key's holder writes the seat.
	described, _ := mintReadingSeat(t, ctx, founder.ID, founder.Domain, "founder", teamID)
	raw, _ := json.Marshal(described)
	seatFile := filepath.Join(t.TempDir(), "seat.json")
	if err := os.WriteFile(seatFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	seat := filepath.Join(t.TempDir(), "seat")
	if written := run("id", "grant", "seat", "--from", seatFile, "--out", seat); written.exit != 0 {
		t.Fatalf("write the seat: exit %d, %s %s", written.exit, written.stdout, written.stderr)
	}
	fromSeat := []string{"--identity-home", seat}

	// ---- the stream: the same lines as the person's own ----
	mine := startMailSync(t, asFounder...)
	want := mine.until("the founder's synced line", lineIs("synced"))
	mine.ends()
	theirs := startMailSync(t, fromSeat...)
	got := theirs.until("the seat's synced line", lineIs("synced"))
	theirs.until("the seat's open stream", lineIs("connected"))
	if shapes := shape(got); !slices.Equal(shapes, shape(want)) || !slices.Equal(shapes, []string{"ready", "replay", "thread " + threadA, "mail " + a1, "mail " + a2, "synced"}) {
		t.Fatalf("the seat printed\n%v\nthe person's own sync printed\n%v", shapes, shape(want))
	}
	for _, id := range []string{a1, a2} {
		if seatMail, ownMail := mailOf(t, got, id), mailOf(t, want, id); !reflect.DeepEqual(seatMail, ownMail) {
			t.Fatalf("mail %s from the seat\n%v\nfrom the person's own sync\n%v", id, seatMail, ownMail)
		}
	}
	if fromBob := mailOf(t, got, a1); fromBob["verification_status"] != string(awid.Verified) || fromBob["body"] != "From Bob" {
		t.Fatalf("Bob's mail, read from the seat: %v", fromBob)
	}

	// A mail that comes in, and an agent-side resolve, reach the seat's stream:
	// the event stream and the passive watch both admit the grant.
	a3, _ := sends("Bob's second mail", append([]string{"mail", "reply", a2, "--body", "Again, from Bob"}, asBob...)...)
	arrived := theirs.until("the line of the new mail", func(line map[string]any) bool {
		mail, _ := line["mail"].(map[string]any)
		return line["type"] == "mail" && mail["message_id"] == a3
	})
	if mailOf(t, arrived, a3)["body"] != "Again, from Bob" {
		t.Fatalf("the new mail at the seat: %v", arrived)
	}
	if resolved := run(append([]string{"mail", "resolve", threadA}, asBob...)...); resolved.exit != 0 {
		t.Fatalf("Bob resolves: exit %d, %s %s", resolved.exit, resolved.stdout, resolved.stderr)
	}
	state := theirs.until("the thread's line after the resolve", func(line map[string]any) bool {
		thread, _ := line["thread"].(map[string]any)
		inner, _ := thread["thread"].(map[string]any)
		return line["type"] == "thread" && inner != nil && inner["resolved"] == true
	})
	if len(state) == 0 {
		t.Fatal("no thread line with the resolved state")
	}

	// ---- a send from the stream: nothing is sent ----
	// Into an encrypted thread the answer is the same: the seat holds no key
	// of the person's to encrypt with either.
	_, encrypted := sends("Bob's encrypted mail", append([]string{"mail", "send", "--to", "founder", "--encrypt", "--subject", "Second matter", "--body", "Encrypted, from Bob"}, asBob...)...)
	for id, thread := range map[string]string{"s-1": threadA, "s-2": encrypted} {
		theirs.write(`{"op":"send","id":"` + id + `","conversation_id":"` + thread + `","body":"From the seat"}`)
		refused := theirs.until("the answer to the send "+id, func(line map[string]any) bool { return line["id"] == id })
		if answer := refused[len(refused)-1]; answer["type"] != "error" || answer["code"] != syncNotSent || answer["reason"] != codeSendNeedsOwnClient {
			t.Fatalf("a send %s from a reading seat answered %v", id, answer)
		}
	}
	theirs.ends()

	// ---- the one-thread read: the same state as the person reads ----
	thread := func(args ...string) map[string]any {
		t.Helper()
		out := run(append([]string{"mail", "show", "--conversation-id", threadA, "--json"}, args...)...)
		var shown struct {
			Thread   map[string]any   `json:"thread"`
			Messages []map[string]any `json:"messages"`
		}
		if err := json.Unmarshal(out.stdout, &shown); err != nil || out.exit != 0 || shown.Thread == nil {
			t.Fatalf("mail show %v: exit %d, %s %s", args, out.exit, out.stdout, out.stderr)
		}
		if len(shown.Messages) != 4 {
			t.Fatalf("mail show %v has %d mails, want the 3 and the resolve", args, len(shown.Messages))
		}
		return shown.Thread
	}
	if seatThread, ownThread := thread(fromSeat...), thread(asFounder...); !reflect.DeepEqual(seatThread, ownThread) || seatThread["resolved"] != true {
		t.Fatalf("the thread from the seat\n%v\nas the person reads it\n%v", seatThread, ownThread)
	}

	// ---- sends from the seat: its client signs no message, so none goes ----
	before := len(run(append([]string{"mail", "show", "--conversation-id", threadA, "--json"}, asFounder...)...).stdout)
	for _, send := range [][]string{
		{"mail", "send", "--to", "bob", "--subject", "S", "--body", "B"},
		{"mail", "reply", a3, "--body", "B"},
		{"mail", "send", "--conversation-id", encrypted, "--body", "B"},
		// The seat's client refuses every message, whatever command builds it.
		{"chat", "send-and-leave", "bob", "From the seat"},
	} {
		out := run(append(send, fromSeat...)...)
		if out.exit == 0 || !strings.Contains(string(out.stdout)+string(out.stderr), codeSendNeedsOwnClient) {
			t.Fatalf("%v from a reading seat: exit %d, %s %s", send, out.exit, out.stdout, out.stderr)
		}
	}
	// An act on a thread is refused by the client's own rule for every seat:
	// an act is sent only in a mail that the identity itself signs.
	if out := run(append([]string{"mail", "reopen", threadA}, fromSeat...)...); out.exit == 0 || !strings.Contains(string(out.stdout)+string(out.stderr), "nothing was sent") {
		t.Fatalf("mail reopen from a reading seat: exit %d, %s %s", out.exit, out.stdout, out.stderr)
	}
	if after := len(run(append([]string{"mail", "show", "--conversation-id", threadA, "--json"}, asFounder...)...).stdout); after != before {
		t.Fatalf("an act from the seat changed the thread: %d bytes, before %d", after, before)
	}
}

// The seat file names where the seat verifies senders and whose key signed
// its team: each is checked before anything is written.
func TestGrantSeatFileRefusesWhatIsNotCanonical(t *testing.T) {
	_, session, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	subject, _, _ := ed25519.GenerateKey(rand.Reader)
	good := map[string]any{
		"v": 1, "grant_id": "5c4d9a52-9f0c-4f2f-8a53-0c1f6e6f7a10", "team_id": "work:acme.example",
		"aweb_url": "https://mail.acme.example", "registry_url": "https://registry.acme.example",
		"identity_registry_url": "https://ids.acme.example", "expires_at": "never", "scopes": []string{"mail.read"},
		"subject":     map[string]any{"did_aw": "did:aw:2QNqRHZQVpyPjzabQQyKZQ5dVhg2", "did_key": awid.ComputeDIDKey(subject), "alias": "ana", "kind": "human"},
		"session_key": base64.RawStdEncoding.EncodeToString(session.Seed()),
	}
	write := func(change func(map[string]any)) (string, error) {
		file := map[string]any{}
		for name, value := range good {
			file[name] = value
		}
		change(file)
		raw, _ := json.Marshal(file)
		path := filepath.Join(t.TempDir(), "seat.json")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(t.TempDir(), "seat")
		_, err := writeGrantSeatFromFile(path, out)
		return out, err
	}
	if out, err := write(func(map[string]any) {}); err != nil {
		t.Fatalf("the file as it should be: %v", err)
	} else if _, err := os.Stat(filepath.Join(out, "grant.yaml")); err != nil {
		t.Fatalf("no seat was written: %v", err)
	}
	for name, change := range map[string]func(map[string]any){
		"a registry with a path":      func(f map[string]any) { f["registry_url"] = "https://registry.acme.example/v1" },
		"a registry with a user":      func(f map[string]any) { f["identity_registry_url"] = "https://user@ids.acme.example" },
		"a server that is not a base": func(f map[string]any) { f["aweb_url"] = "https://mail.acme.example/api/" },
		"a team key that is no key":   func(f map[string]any) { f["team_did_key"] = "did:key:nothing" },
		"a session key of wrong size": func(f map[string]any) { f["session_key"] = "AAAA" },
		"a member the client has not": func(f map[string]any) { f["note"] = "x" },
	} {
		out, err := write(change)
		if err == nil {
			t.Errorf("%s was written", name)
		}
		if entries, _ := os.ReadDir(out); len(entries) != 0 {
			t.Errorf("%s left %d entries in the seat directory", name, len(entries))
		}
	}
}
