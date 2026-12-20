package chat

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

const rosterWaitConversationID = "55555555-5555-4555-8555-555555555555"

// A chat wait can run for minutes (`aweb chat extend-wait`). The checks of the
// messages that it receives share one read of the team roster for at most
// awid.SenderRosterLife, and the first check after that reads the roster again
// (this fork): alice, removed from the team during the wait, no longer reads
// as a current member.
//
// Not parallel: it sets waitRosterClock, which every wait reads.
func TestAChatWaitReadsTheRosterAgainAfterItsLife(t *testing.T) {
	for _, c := range []struct {
		name   string
		step   time.Duration
		reads  int
		second awid.VerificationStatus
	}{
		{"within the life: one read, which still has alice", 0, 1, awid.Verified},
		{"after the life: a new read, which has no alice", awid.SenderRosterLife, 2, awid.IdentityMismatch},
	} {
		t.Run(c.name, func(t *testing.T) {
			clock := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
			waitRosterClock = func() time.Time {
				now := clock
				clock = clock.Add(c.step)
				return now
			}
			t.Cleanup(func() { waitRosterClock = nil })

			result, reads := waitForTwoMessagesFromAlice(t)
			if reads != c.reads {
				t.Fatalf("roster reads=%d; want %d", reads, c.reads)
			}
			if len(result.Events) != 2 {
				t.Fatalf("events=%d; want 2", len(result.Events))
			}
			if got := result.Events[0].VerificationStatus; got != awid.Verified {
				t.Fatalf("first message: %s; want %s", got, awid.Verified)
			}
			if got := result.Events[1].VerificationStatus; got != c.second {
				t.Fatalf("second message: %s; want %s", got, c.second)
			}
		})
	}
}

// waitForTwoMessagesFromAlice runs a wait in which alice, a member of bob's
// team, sends two signed messages. The team's roster has alice at its first
// read and not after. It gives the wait's result and the number of roster
// reads.
func waitForTwoMessagesFromAlice(t *testing.T) (*SendResult, int) {
	t.Helper()
	_, aliceKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	aliceDID := awid.ComputeDIDKey(aliceKey.Public().(ed25519.PublicKey))
	_, bobKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	bobDID := awid.ComputeDIDKey(bobKey.Public().(ed25519.PublicKey))

	var mu sync.Mutex
	reads := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/agents" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		reads++
		first := reads == 1
		mu.Unlock()
		members := []awid.AgentView{{Alias: "bob", DIDKey: bobDID, IdentityScope: awid.IdentityModeLocal}}
		if first {
			members = append(members, awid.AgentView{Alias: "alice", DIDKey: aliceDID, IdentityScope: awid.IdentityModeLocal})
		}
		_ = json.NewEncoder(w).Encode(awid.ListAgentsResponse{TeamID: "backend:acme.com", Agents: members})
	}))
	t.Cleanup(server.Close)

	_, teamKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{
		Team:          "backend:acme.com",
		MemberDIDKey:  bobDID,
		Alias:         "bob",
		IdentityScope: awid.IdentityModeLocal,
	})
	if err != nil {
		t.Fatal(err)
	}
	client, err := awid.NewWithCertificate(server.URL, bobKey, cert)
	if err != nil {
		t.Fatal(err)
	}
	client.SetAddress("backend:acme.com/bob")
	client.SetPinStore(awid.NewPinStore(), "")
	client.SetResolver(&awid.ChainResolver{Team: &awid.TeamRosterResolver{Client: client, TeamID: "backend:acme.com"}})

	var stream strings.Builder
	for i, messageID := range []string{"66666666-6666-4666-8666-666666666661", "66666666-6666-4666-8666-666666666662"} {
		env := &awid.MessageEnvelope{
			From:           "acme.com/alice",
			FromDID:        aliceDID,
			To:             "acme.com/bob",
			ToDID:          bobDID,
			Type:           "chat",
			Body:           fmt.Sprintf("message %d", i+1),
			Timestamp:      "2026-12-20T10:00:00Z",
			MessageID:      messageID,
			ConversationID: rosterWaitConversationID,
		}
		signature, err := awid.SignMessage(aliceKey, env)
		if err != nil {
			t.Fatal(err)
		}
		row, err := json.Marshal(map[string]any{
			"type":            "message",
			"session_id":      rosterWaitConversationID,
			"conversation_id": rosterWaitConversationID,
			"message_id":      messageID,
			"from_agent":      "alice",
			"from_address":    "acme.com/alice",
			"to_address":      "acme.com/bob",
			"from_did":        aliceDID,
			"to_did":          bobDID,
			"body":            env.Body,
			"timestamp":       env.Timestamp,
			"signature":       signature,
			"signing_key_id":  aliceDID,
			"signed_payload":  awid.CanonicalJSON(env),
		})
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&stream, "event: message\ndata: %s\n\n", row)
	}
	opened := false
	openStream := func(context.Context, string, time.Time, *time.Time, int64) (*awid.SSEStream, error) {
		if opened {
			return nil, io.EOF
		}
		opened = true
		return awid.NewSSEStream(io.NopCloser(strings.NewReader(stream.String()))), nil
	}
	// The first message is kept and the wait goes on; the second is the
	// reply that ends it.
	accept := func(ev Event) eventDisposition {
		if strings.HasSuffix(ev.MessageID, "2") {
			return acceptEvent
		}
		return collectEvent
	}
	// A command shares one roster read across its checks (main.go), as here.
	command := awid.WithSenderRosterRead(context.Background())
	result, err := waitForMessage(command, client, openStream, rosterWaitConversationID, nil, "bob", 5, nil, nil, accept)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	return result, reads
}
