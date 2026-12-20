package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
)

// The refusing-registry test of the parent check: the person reads a thread
// whose only parent line comes from its agent, a did:key agent of
// example.com (the frozen vectors' local-child-nearest-human chain), and the
// registry of example.com answers 429 for the line's status request. The
// check is the real one: DNS, the pin, the status read, the verifier. The
// thread then has no parent, and parent_check names the line: its evidence
// could not be got. Without the fix, the check reads the 429 as "not the
// agent", and the thread has no parent and nothing to say why.
//
// The test reads the state as the JSON that the client prints, and uses no
// name that only the fix has, so that it also runs on the code before the
// fix, where it fails.
func TestARegistryThatRefusesTheStatusReadGivesParentCheck(t *testing.T) {
	chain, agentKey, personID, personKey, rootKey := parentVectorChain(t)
	var mu sync.Mutex
	var statusReads int
	var others []string
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodPost && r.URL.Path == "/v1/id-certificates/status" {
			statusReads++
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"detail":{"code":"rate_limited","message":"too many requests"}}`))
			return
		}
		others = append(others, r.Method+" "+r.URL.Path)
		http.NotFound(w, r)
	}))
	t.Cleanup(registry.Close)
	previous := teamServiceResolver
	// The record names no registry: the client's own registry (the pin) is
	// the domain's, and it may be a loopback address.
	teamServiceResolver = parentTestDNS{"_awid.example.com": "awid=v1; controller=" + rootKey + ";"}
	t.Cleanup(func() { teamServiceResolver = previous })

	raw, err := awid.New(registry.URL)
	if err != nil {
		t.Fatal(err)
	}
	c := messaging{Client: &aweb.Client{Client: raw}, person: &humanSigningSession{}}
	c.Client.SetStableID(personID)
	c.Service.Registry = registry.URL
	indexed := &awid.ConversationItem{
		ConversationType: "mail", ConversationID: "thread",
		ParticipantDetails: []awid.ConversationParticipant{
			{ParticipantRef: &awid.ParticipantRef{Kind: "native", DID: personID}},
			{ParticipantRef: &awid.ParticipantRef{Kind: "native", DID: agentKey}},
		},
	}
	body := "parent: 11111111-1111-4111-8111-111111111111"
	payload := awid.CanonicalJSON(&awid.MessageEnvelope{
		FromDID: agentKey, ToDID: personKey, ToStableID: personID,
		Type: "mail", MessageID: "m1", ConversationID: "thread", Body: body,
	})
	rows := []awid.InboxMessage{{
		MessageID: "m1", ConversationID: "thread", FromDID: agentKey,
		Body: body, SignedPayload: payload, VerificationStatus: awid.Verified,
		IDChain: chain, CreatedAt: "2026-12-20T10:00:00Z",
	}}

	state := threadState{Questions: []threadQuestion{}}
	foldThreadParents(context.Background(), c, "thread", rows, indexed, &state)
	printed, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the thread's state: %s", printed)
	mu.Lock()
	defer mu.Unlock()
	if statusReads == 0 || len(others) != 0 {
		t.Fatalf("the registry got %d status reads and %v; want the status read alone", statusReads, others)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(printed, &fields); err != nil {
		t.Fatal(err)
	}
	if _, ok := fields["parent_conversation_id"]; ok {
		t.Fatalf("a parent line whose status read got 429 set the parent: %s", printed)
	}
	if got := string(fields["parent_check"]); got != `{"message_id":"m1","status":"unavailable"}` {
		t.Fatalf("after a 429 for the line's status read, the thread's state is %s; want parent_check naming m1 as unavailable", printed)
	}
}

// parentVectorChain is the frozen vectors' local-child-nearest-human case:
// the chain alice -> coordinator under example.com, the coordinator's
// did:key, alice's did:aw and did:key, and the namespace's controller key.
func parentVectorChain(t *testing.T) (chain map[string]any, agentKey, personID, personKey, rootKey string) {
	t.Helper()
	raw, err := os.ReadFile("../../../../../docs/vectors/id-certificates-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Keys map[string]struct {
			DIDKey string `json:"did_key"`
			DIDAW  string `json:"did_aw"`
		} `json:"keys"`
		Certificates map[string]struct {
			Signed map[string]any `json:"signed"`
		} `json:"certificates"`
		Cases []struct {
			Name    string   `json:"name"`
			Chain   []string `json:"chain"`
			Subject struct {
				ID string `json:"id"`
			} `json:"subject"`
			Expected struct {
				HumanID string `json:"human_id"`
			} `json:"expected"`
		} `json:"verification_cases"`
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	if err := decoder.Decode(&vectors); err != nil {
		t.Fatal(err)
	}
	for _, c := range vectors.Cases {
		if c.Name != "local-child-nearest-human" {
			continue
		}
		var certificates []any
		for _, name := range c.Chain {
			certificates = append(certificates, vectors.Certificates[name].Signed)
		}
		first, _ := vectors.Certificates[c.Chain[0]].Signed["certificate"].(map[string]any)
		rootKey, _ = first["issuer_key"].(string)
		for _, key := range vectors.Keys {
			if key.DIDAW == c.Expected.HumanID {
				personKey = key.DIDKey
			}
		}
		if rootKey == "" || personKey == "" {
			t.Fatal("the vectors' case local-child-nearest-human has no root key or no person key")
		}
		chain = map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": certificates}
		return chain, c.Subject.ID, c.Expected.HumanID, personKey, rootKey
	}
	t.Fatal("the vectors have no case local-child-nearest-human")
	return nil, "", "", "", ""
}

// parentTestDNS answers the TXT records it holds, and no other name.
type parentTestDNS map[string]string

func (d parentTestDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	if record, ok := d[strings.TrimSuffix(name, ".")]; ok {
		return []string{record}, nil
	}
	return nil, errors.New("no such host")
}
