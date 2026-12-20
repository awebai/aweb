package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// A command keeps one status reader for each checked registry authority, so
// that a list of threads reuses what the registry answered. A reader lives
// parentStatusLife at most, so a long-lived process reads again.
func TestParentStatusKeepsOneReaderForEachAuthority(t *testing.T) {
	made := 0
	previous := newParentStatus
	newParentStatus = func(registry *awid.RegistryClient, domain string, authority awid.DomainAuthority) parentEvidence {
		made++
		return previous(registry, domain, authority)
	}
	t.Cleanup(func() { newParentStatus = previous })
	at := time.Unix(1_800_000_000, 0)
	status := &parentStatus{now: func() time.Time { return at }}
	const registry, domain = "https://registry.one.test", "one.test"
	authority := awid.DomainAuthority{ControllerDID: "did:key:z6MkOne", RegistryURL: registry, DNSName: "_awid.one.test"}
	read := func(registry, domain string, authority awid.DomainAuthority) *parentStatusReader {
		t.Helper()
		reader, err := status.reader(registry, domain, authority)
		if err != nil || reader == nil {
			t.Fatalf("reader(%s, %s): %v", registry, domain, err)
		}
		return reader
	}

	first := read(registry, domain, authority)
	if again := read(registry, domain, authority); again != first || made != 1 {
		t.Fatalf("the same authority made %d readers; want the first one again", made)
	}
	other := authority
	other.ControllerDID = "did:key:z6MkOther"
	for name, reader := range map[string]*parentStatusReader{
		"another domain":    read(registry, "two.test", authority),
		"another authority": read(registry, domain, other),
		"another registry":  read("https://registry.two.test", domain, authority),
	} {
		if reader == first {
			t.Fatalf("%s reused the first authority's reader", name)
		}
	}
	at = at.Add(parentStatusLife - time.Second)
	if read(registry, domain, authority) != first {
		t.Fatal("a reader younger than parentStatusLife was not reused")
	}
	at = at.Add(time.Second)
	if read(registry, domain, authority) == first {
		t.Fatal("a reader of parentStatusLife was reused")
	}

	// A client with no parentStatus keeps nothing and still reads.
	var none *parentStatus
	if reader, err := none.reader(registry, domain, authority); err != nil || reader == nil {
		t.Fatalf("no parentStatus: %v", err)
	}
}

// One command asks the registry once for each distinct status request: the
// evidence of a request that was read is reused, and so is the failure of one
// that could not be read, with the HTTP status the registry gave. Another
// request is asked for itself.
func TestParentStatusReadsEachRequestOnce(t *testing.T) {
	var asked atomic.Int64
	var refuse atomic.Bool
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/id-certificates/status" {
			http.NotFound(w, r)
			return
		}
		asked.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if refuse.Load() {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"detail":{"code":"rate_limited","message":"too many requests"}}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(registry.Close)
	const domain = "one.test"
	authority := awid.DomainAuthority{ControllerDID: "did:key:z6MkOne", RegistryURL: registry.URL, DNSName: "_awid.one.test"}
	status := &parentStatus{}
	reader, err := status.reader(registry.URL, domain, authority)
	if err != nil {
		t.Fatal(err)
	}
	read := func(id string) {
		t.Helper()
		if evidence := reader.IDChainEvidence(context.Background(), nil, awid.IDChainSubject{ID: id, DIDKey: "did:key:z6MkAgent"}, domain); evidence == nil {
			t.Fatalf("no evidence for %s", id)
		}
	}

	read("did:aw:agent")
	read("did:aw:agent")
	if got := asked.Load(); got != 1 {
		t.Fatalf("two reads of one request asked the registry %d times; want once", got)
	}
	read("did:aw:other")
	if got := asked.Load(); got != 2 {
		t.Fatalf("another request asked the registry %d times in all; want 2", got)
	}

	refuse.Store(true)
	read("did:aw:refused")
	read("did:aw:refused")
	if got := asked.Load(); got != 3 {
		t.Fatalf("two reads of one refused request asked the registry %d times in all; want 3", got)
	}
	failure := reader.failed[parentStatusRequest(nil, awid.IDChainSubject{ID: "did:aw:refused", DIDKey: "did:key:z6MkAgent"}, domain)]
	if code, ok := awid.HTTPStatusCode(failure); !ok || code != http.StatusTooManyRequests {
		t.Fatalf("the kept failure is %v (HTTP %d, %t); want the registry's 429", failure, code, ok)
	}
	// The kept evidence stays: a request that was read is not asked again.
	read("did:aw:agent")
	if got := asked.Load(); got != 3 {
		t.Fatalf("a request that was read asked the registry again (%d in all)", got)
	}
}

// Only an answer that the sender is the agent gives a parent. A definite
// answer that it is not (a person, a revoked agent, another ID) drops the
// line, and so, for now, does evidence that could not be read.
func TestOnlyACheckedAgentGivesAParent(t *testing.T) {
	const sender = "did:key:z6MkAgent"
	for _, c := range []struct {
		name string
		who  whoAnswer
		want bool
	}{
		{"the agent", checkedWho(sender, "agent", true, "verified"), true},
		{"another sender", checkedWho("did:key:z6MkOther", "agent", true, "verified"), false},
		{"a person", checkedWho(sender, "human", true, "verified"), false},
		{"a revoked agent", checkedWho(sender, "agent", false, "revoked"), false},
		{"unread evidence", checkedWho(sender, "", false, string(awid.IDChainOutcomeUnavailable)), false},
	} {
		if got := parentAgentIdentity(c.who, sender); got != c.want {
			t.Errorf("%s: %t, want %t", c.name, got, c.want)
		}
	}
}

func checkedWho(id, kind string, valid bool, outcome string) whoAnswer {
	who := whoAnswer{ID: id}
	who.Outcome = outcome
	if outcome == string(awid.IDChainOutcomeUnavailable) {
		who.Reason = "evidence_unavailable"
	}
	if kind != "" {
		who.Kind = ptrTo(kind)
	}
	if outcome != string(awid.IDChainOutcomeUnavailable) {
		who.IdentityValid = ptrTo(valid)
	}
	return who
}

func ptrTo[T any](v T) *T { return &v }
