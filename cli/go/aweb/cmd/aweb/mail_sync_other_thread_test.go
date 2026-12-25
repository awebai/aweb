package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
)

const (
	strayAsked = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	strayOther = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	strayMail  = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
)

// strayRowClient is a client of a service that gives, as a row of the thread
// strayAsked, a mail that is signed for signedThread and whose row says so. The
// mail's signature is right, and the client's own check of it runs.
func strayRowClient(t *testing.T, signedThread string) messaging {
	t.Helper()
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	did := awid.ComputeDIDKey(key.Public().(ed25519.PublicKey))
	env := &awid.MessageEnvelope{FromDID: did, ToDID: did, Type: "mail", Subject: "Words of another thread", Body: "Yes, do it.",
		Timestamp: syncTestTime(1), MessageID: strayMail, ConversationID: signedThread}
	signature, err := awid.SignMessage(key, env)
	if err != nil {
		t.Fatal(err)
	}
	row := awid.InboxMessage{MessageID: strayMail, ConversationID: signedThread, FromDID: did, ToDID: did, Subject: env.Subject, Body: env.Body,
		CreatedAt: env.Timestamp, Signature: signature, SigningKeyID: did, SignedPayload: awid.CanonicalJSON(env),
		SenderMembership: &awid.SenderMembership{TeamID: "crew:acme.com", State: "active", MemberDIDKey: did, MemberAlias: "sam"}}
	origin := eventsProxyServing(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/conversations":
			_ = json.NewEncoder(w).Encode(awid.ConversationsResponse{Conversations: []awid.ConversationItem{{
				ConversationType: "mail", ConversationID: strayAsked, LastMessageAt: env.Timestamp, FirstMessageID: strayMail, Title: env.Subject}}})
		case "/v1/messages/conversations/" + strayAsked:
			_ = json.NewEncoder(w).Encode(awid.InboxResponse{Messages: []awid.InboxMessage{row}})
		case "/v1/messages/" + strayMail:
			_ = json.NewEncoder(w).Encode(row)
		default:
			http.NotFound(w, r)
		}
	})
	client, err := awid.NewWithIdentity(origin, key, did)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Message(context.Background(), strayMail)
	if err != nil || len(resp.Messages) != 1 {
		t.Fatalf("the exact read: %v", err)
	}
	if status := resp.Messages[0].VerificationStatus; status != awid.Verified {
		t.Fatalf("the mail by itself is %q; the test needs a mail whose signature is right", status)
	}
	return messaging{Client: &aweb.Client{Client: client}}
}

// A mail that is signed for one thread, or for none, is no mail of another
// thread, whatever thread the service gives it in: its line there is a
// withheld line, and it gives that thread no title.
func TestMailSyncWithholdsAMailOfAnotherThread(t *testing.T) {
	for _, c := range []struct{ name, thread, code string }{
		{"signed for another thread", strayOther, "failed"},
		{"signed for no thread", "", "verified_legacy"},
	} {
		client := strayRowClient(t, c.thread)
		withheld := []string{"thread " + strayAsked, "withheld " + strayMail + " " + c.code, "synced"}
		check := func(t *testing.T, s *mailSync, out *syncBuffer, want []string) {
			t.Helper()
			lines := syncLinesOf(t, out)
			if got := withheldShape(lines); !slices.Equal(got, want) {
				t.Fatalf("the sync printed\n%v\nwant\n%v", got, want)
			}
			for _, line := range lines {
				if line["type"] == "withheld" && line["conversation_id"] != strayAsked {
					t.Fatalf("the withheld line is not in the thread that it was read in: %v", line)
				}
				if thread, _ := line["thread"].(map[string]any); thread["title"] != nil {
					t.Fatalf("the thread has the title of a mail that is not its own: %v", thread)
				}
			}
		}
		t.Run(c.name+", a whole read", func(t *testing.T) {
			s, out, _ := testSync()
			if err := s.catchUp(t.Context(), client); err != nil {
				t.Fatal(err)
			}
			check(t, s, out, withheld)
		})
		t.Run(c.name+", a read after a cursor", func(t *testing.T) {
			s, out, _ := testSync()
			s.since, s.newest = syncTime(syncTestTime(0)), syncTime(syncTestTime(0))
			if err := s.catchUp(t.Context(), client); err != nil {
				t.Fatal(err)
			}
			check(t, s, out, withheld)
		})
	}

	// An event names a thread for a mail that names none.
	t.Run("signed for no thread, as its event comes", func(t *testing.T) {
		client := strayRowClient(t, "")
		s, out, _ := testSync()
		s.caughtUp = true
		if err := s.printMail(t.Context(), client, syncArrival{messageID: strayMail, conversationID: strayAsked, createdAt: syncTestTime(1)}); err != nil {
			t.Fatal(err)
		}
		lines := syncLinesOf(t, out)
		if got, want := withheldShape(lines), []string{"thread " + strayAsked, "withheld " + strayMail + " verified_legacy"}; !slices.Equal(got, want) {
			t.Fatalf("the sync printed\n%v\nwant\n%v", got, want)
		}
		if thread, _ := lines[0]["thread"].(map[string]any); thread["title"] != nil {
			t.Fatalf("the thread has the title of a mail that is not its own: %v", thread)
		}
	})
}
