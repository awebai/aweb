package main

import (
	"crypto/ed25519"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// seatWorld is a resident, its grant seat, and a teammate, bob, all on the
// real stack with the team's server record published.
type seatWorld struct {
	*grantWorld
	seat    standinghome.Home
	bob     standinghome.Home
	bobKey  ed25519.PrivateKey
	bobSDK  *awid.Client
	grantID string
}

func newSeatWorld(t *testing.T, scopes ...string) *seatWorld {
	t.Helper()
	g := newMintWorld(t)
	if len(scopes) == 0 {
		scopes = []string{"mail.read,mail.send,chat.read,chat.send,events.read"}
	}
	out := seatPath(t)
	minted := g.mint(t, g.resident, grantMintRequest{Scopes: scopes, TTL: grantNeverTTL, Out: out})
	bob, bobKey, bobSDK := member(t, g.ctx, g.w, "bob")
	return &seatWorld{grantWorld: g, seat: resolvedSeat(t, out), bob: bob, bobKey: bobKey, bobSDK: bobSDK, grantID: minted.GrantID}
}

// runSeat runs aweb with the seat selected, for its grant's team.
func (s *seatWorld) runSeat(t *testing.T, args ...string) awebRun {
	t.Helper()
	argv := append([]string{"--identity-home", s.seat.Root, "--team", s.w.teamID}, args...)
	return runAweb(t, s.ctx, s.bin, canonicalDir(t), "http://127.0.0.1:9", nil, argv...)
}

// A seat sends mail as its resident: the recipient receives it from the
// resident's alias. Without a custody socket the seat signs with its session
// key, not the resident's, so the recipient sees it unverified, as with aw's
// grant homes; a seat signs as its resident only through custody.
func TestGrantSeatSendsMailAsItsResident(t *testing.T) {
	s := newSeatWorld(t)

	run := s.runSeat(t, "mail", "send", "--to", "bob", "--subject", "from the seat", "--body-file", bodyFile(t, "sent through the grant"), "--json")
	sent := decodeSend(t, run)
	got := received(t, s.ctx, s.bobSDK, sent.MessageID)
	if got.FromAlias != "resident" || got.Subject != "from the seat" || got.Body != "sent through the grant" {
		t.Fatalf("bob received %+v", got)
	}
	shown := shownMessage(t, s.ctx, s.bin, s.bob, s.w.teamID, sent.MessageID)
	if shown.VerificationStatus != "unverified" {
		t.Fatalf("bob's view of the seat's mail: %+v", shown)
	}
}

// A seat reads mail sent to its resident, and verifies the sender at the
// resident's pinned registry, as the resident does. The mail names the
// resident's did:key as its signed recipient.
func TestGrantSeatReadsItsResidentsMailVerified(t *testing.T) {
	s := newSeatWorld(t)
	sent, err := s.bobSDK.SendMessage(s.ctx, &awid.SendMessageRequest{ToDID: didOf(s.key), Subject: "to the resident", Body: "read by the seat"})
	if err != nil {
		t.Fatalf("bob sends: %v", err)
	}

	shown := shownMessage(t, s.ctx, s.bin, s.seat, s.w.teamID, sent.MessageID)
	if shown.Subject != "to the resident" || shown.Body != "read by the seat" || shown.VerificationStatus != "verified" {
		t.Fatalf("the seat shows %+v", shown)
	}
}

// A seat's whole journey ends at its resident's revocation: it reads mail
// sent to its resident and replies in the thread, and once the resident
// revokes the grant the server refuses the seat's send and read alike.
func TestGrantSeatIsRefusedOnceItsResidentRevokes(t *testing.T) {
	s := newSeatWorld(t)
	source, err := s.bobSDK.SendMessage(s.ctx, &awid.SendMessageRequest{ToDID: didOf(s.key), Subject: "plans", Body: "what next?"})
	if err != nil {
		t.Fatalf("bob sends: %v", err)
	}
	if shown := shownMessage(t, s.ctx, s.bin, s.seat, s.w.teamID, source.MessageID); shown.Body != "what next?" {
		t.Fatalf("the seat shows %+v", shown)
	}
	reply := decodeSend(t, s.runSeat(t, "mail", "reply", source.MessageID, "--body-file", bodyFile(t, "the seat replies"), "--json"))
	if reply.ConversationID != source.ConversationID {
		t.Fatalf("the seat's reply went to conversation %s, not %s", reply.ConversationID, source.ConversationID)
	}
	if got := received(t, s.ctx, s.bobSDK, reply.MessageID); got.FromAlias != "resident" || got.Body != "the seat replies" {
		t.Fatalf("bob received %+v", got)
	}

	if run := s.run(t, s.resident, "revoke", s.grantID); run.exit != 0 {
		t.Fatalf("the resident revokes: exit %d\nstdout: %s\nstderr: %s", run.exit, run.stdout, run.stderr)
	}
	s.requireEveryMessagingCommandRefused(t, source.MessageID, "grant_revoked")
}

// aweb-adyx.11.12: a seat whose grant expired names that under its own code
// from every messaging command, before any request, with no retry advice.
func TestGrantSeatNamesAnExpiredGrantUnderItsCode(t *testing.T) {
	s := newSeatWorld(t)
	source, err := s.bobSDK.SendMessage(s.ctx, &awid.SendMessageRequest{ToDID: didOf(s.key), Subject: "plans", Body: "what next?"})
	if err != nil {
		t.Fatalf("bob sends: %v", err)
	}
	grant, err := awconfig.LoadGrantHome(s.seat.Root)
	if err != nil {
		t.Fatal(err)
	}
	grant.ExpiresAt = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	if err := awconfig.SaveGrantHomeTo(filepath.Join(s.seat.Root, standinghome.GrantFile), grant); err != nil {
		t.Fatal(err)
	}
	s.requireEveryMessagingCommandRefused(t, source.MessageID, "grant_expired")
}

// requireEveryMessagingCommandRefused runs each mail and chat command from the
// seat and requires the grant's end under code: the --json error envelope's
// code, the code in the text, and no advice to retry or to try another
// address, which cannot help a grant that ended.
func (s *seatWorld) requireEveryMessagingCommandRefused(t *testing.T, messageID, code string) {
	t.Helper()
	for _, args := range [][]string{
		{"mail", "send", "--to", "bob", "--subject", "after", "--body-file", bodyFile(t, "after the end"), "--json"},
		{"mail", "inbox", "--json"},
		{"mail", "show", "--message-id", messageID, "--json"},
		{"mail", "reply", messageID, "--body-file", bodyFile(t, "a late reply"), "--json"},
		{"chat", "send-and-wait", "bob", "--wait", "5", "--body-file", bodyFile(t, "ping"), "--json"},
		{"chat", "pending", "--json"},
	} {
		run := s.runSeat(t, args...)
		var envelope cliErrorEnvelope
		decodeErr := json.Unmarshal(run.stdout, &envelope)
		text := string(run.stderr)
		if run.exit == 0 || decodeErr != nil || envelope.Error.Code != code || !strings.Contains(text, code) ||
			strings.Contains(strings.ToLower(text+envelope.Error.Message), "retry") || strings.Contains(text, "full address") {
			t.Fatalf("%v from a seat whose grant ended (%s): exit %d\nstdout: %s\nstderr: %s", args[:2], code, run.exit, run.stdout, run.stderr)
		}
	}
}

// A seat streams its resident's events until its timeout.
func TestGrantSeatStreamsEvents(t *testing.T) {
	s := newSeatWorld(t)
	run := s.runSeat(t, "events", "stream", "--timeout", "2", "--json")
	if run.exit != 0 {
		t.Fatalf("events stream from a seat: exit %d\nstdout: %s\nstderr: %s", run.exit, run.stdout, run.stderr)
	}
}

// What a seat may not do is refused before any request: an encrypted send
// (a seat has no keyring), another team, an expired grant, and every
// command that needs the resident's own authority.
func TestGrantSeatRefusesWhatItHoldsNoAuthorityFor(t *testing.T) {
	s := newSeatWorld(t)

	run := s.runSeat(t, "mail", "send", "--to", "bob", "--subject", "s", "--body-file", bodyFile(t, "b"), "--e2ee", "--json")
	if run.exit == 0 || !strings.Contains(string(run.stdout)+string(run.stderr), "no custody socket to sign encrypted") {
		t.Fatalf("an encrypted send from a seat: exit %d\nstdout: %s\nstderr: %s", run.exit, run.stdout, run.stderr)
	}

	run = runAweb(t, s.ctx, s.bin, canonicalDir(t), "http://127.0.0.1:9", nil,
		"--identity-home", s.seat.Root, "--team", "ops:"+s.w.domain, "mail", "send", "--to", "bob", "--subject", "s", "--body-file", bodyFile(t, "b"), "--json")
	if run.exit == 0 || !strings.Contains(string(run.stdout)+string(run.stderr), "bound to team "+s.w.teamID) {
		t.Fatalf("a seat sending for another team: exit %d\nstdout: %s\nstderr: %s", run.exit, run.stdout, run.stderr)
	}

	for _, args := range [][]string{{"workspace", "status"}, {"id", "team", "list"}, {"who"}} {
		run := s.runSeat(t, append(args, "--json")...)
		if run.exit != 2 || !strings.Contains(string(run.stdout)+string(run.stderr), "this is a grant seat") {
			t.Fatalf("%v from a seat: exit %d\nstdout: %s\nstderr: %s", args, run.exit, run.stdout, run.stderr)
		}
	}

	grant, err := awconfig.LoadGrantHome(s.seat.Root)
	if err != nil {
		t.Fatal(err)
	}
	grant.ExpiresAt = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	if err := awconfig.SaveGrantHomeTo(filepath.Join(s.seat.Root, standinghome.GrantFile), grant); err != nil {
		t.Fatal(err)
	}
	run = s.runSeat(t, "mail", "send", "--to", "bob", "--subject", "s", "--body-file", bodyFile(t, "b"), "--json")
	if run.exit == 0 || !strings.Contains(string(run.stdout)+string(run.stderr), "grant_expired") {
		t.Fatalf("an expired seat: exit %d\nstdout: %s\nstderr: %s", run.exit, run.stdout, run.stderr)
	}
}

func TestCheckGrantExpiry(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct{ raw, want string }{
		{"never", ""},
		{"2026-11-30T12:00:01Z", ""},
		{"2026-11-30T12:00:00Z", "grant_expired"},
		{"2026-11-30T11:00:00Z", "grant_expired"},
		{"tomorrow", "grant_freshness_unavailable"},
		{"", "grant_freshness_unavailable"},
	} {
		err := checkGrantExpiry(tc.raw, now)
		if (tc.want == "" && err != nil) || (tc.want != "" && (err == nil || err.Error() != tc.want)) {
			t.Fatalf("checkGrantExpiry(%q) = %v, want %q", tc.raw, err, tc.want)
		}
	}
}
