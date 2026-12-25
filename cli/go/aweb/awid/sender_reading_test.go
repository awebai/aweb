package awid

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// readingWorld is one service, and senders that each have a domain and a registry
// of their own, <name>.example and <name>.registry.test. "own" is the registry of
// the reader and of its team.
type readingWorld struct {
	t        *testing.T
	server   *httptest.Server
	mu       sync.Mutex
	answers  map[string]string // How a sender's registry answers, by name; "" is well.
	asked    map[string]int    // Questions by registry.
	senders  map[string]*readingSender
	pins     *PinStore
	client   *Client
	messages []InboxMessage
}

type readingSender struct {
	name, domain, registry, stableID string
	id                               checkpointIdentity
	key                              ed25519.PrivateKey
	log                              []*DidKeyEvidence
}

const readingLimit = 1500 * time.Millisecond

func (w *readingWorld) LookupTXT(ctx context.Context, name string) ([]string, error) {
	sender := strings.TrimSuffix(strings.TrimPrefix(name, "_awid."), ".example")
	w.mu.Lock()
	how, known := w.answers[sender], w.senders[sender]
	w.mu.Unlock()
	if known == nil {
		return nil, &notFoundTXT{}
	}
	if how == "dns" {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return []string{"awid=v1; controller=" + known.id.oldDID + "; registry=https://" + known.registry + ";"}, nil
}

func newReadingWorld(t *testing.T) *readingWorld {
	t.Helper()
	w := &readingWorld{t: t, answers: map[string]string{}, asked: map[string]int{}, senders: map[string]*readingSender{}, pins: NewPinStore()}
	registry := httptest.NewTLSServer(http.HandlerFunc(w.registry))
	t.Cleanup(registry.Close)
	w.server = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch {
		case olderServerWithoutMemberLookup(rw, r):
		case strings.HasPrefix(r.URL.Path, "/v1/messages/aaaaaaaa"):
			for _, m := range w.messages {
				if strings.HasSuffix(r.URL.Path, m.MessageID) {
					_ = json.NewEncoder(rw).Encode(m)
				}
			}
		case r.URL.Path == "/v1/messages/inbox":
			_ = json.NewEncoder(rw).Encode(InboxResponse{Messages: w.messages})
		default:
			agents := []AgentView{}
			if own := w.senders["own"]; own != nil {
				agents = append(agents, AgentView{Alias: own.name, DIDKey: own.id.oldDID, DIDAW: own.stableID, Address: own.domain + "/" + own.name, IdentityScope: IdentityModeGlobal})
			}
			_ = json.NewEncoder(rw).Encode(ListAgentsResponse{TeamID: "backend:acme.com", Agents: agents})
		}
	}))
	t.Cleanup(w.server.Close)
	readerKey := seededKey(200)
	client, err := NewWithCertificate(w.server.URL, readerKey, testTeamCertificate(t, readerKey, "bob"))
	if err != nil {
		t.Fatal(err)
	}
	client.SetAddress("backend:acme.com/bob")
	client.SetPinStore(w.pins, "")
	resolver := func(domain string) *RegistryResolver {
		r := NewRegistryResolver(&http.Client{Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // The test's own server.
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, registry.Listener.Addr().String())
			}}}, w)
		routeUntrustedResolverRegistriesToInjectedClient(r)
		r.setRegistryPolicy("https://own.registry.test", domain)
		return r
	}
	client.SetResolver(&ChainResolver{Registry: resolver("acme.com"), DeliveryTeamRegistry: resolver(""),
		Team: &TeamRosterResolver{Client: client, TeamID: "backend:acme.com"}, Pin: &PinResolver{Store: w.pins}})
	w.client = client
	return w
}

// sender makes a sender whose registry answers how.
func (w *readingWorld) sender(name, how string) *readingSender {
	w.t.Helper()
	seed := byte(20 + len(w.senders))
	key := seededKey(seed)
	did, stable := ComputeDIDKey(key.Public().(ed25519.PublicKey)), ComputeStableID(key.Public().(ed25519.PublicKey))
	create := signedDidKeyResolution(w.t, key, &DidKeyResolution{DIDAW: stable, CurrentDIDKey: did,
		LogHead: &DidKeyEvidence{Seq: 1, Operation: "create", NewDIDKey: did, AuthorizedBy: did, Timestamp: "2026-11-01T00:00:00Z"}}).LogHead
	s := &readingSender{name: name, domain: name + ".example", registry: name + ".registry.test", stableID: stable, key: key, log: []*DidKeyEvidence{create}}
	s.id.oldDID, s.id.stableID, s.id.create = did, stable, create
	if name == "own" {
		s.domain = "acme.com"
	}
	w.mu.Lock()
	w.senders[name], w.answers[name] = s, how
	w.mu.Unlock()
	return s
}

// mail puts a mail of s, under its first key, into the inbox.
func (w *readingWorld) mail(s *readingSender) {
	w.t.Helper()
	key, did := s.key, s.id.oldDID
	env := &MessageEnvelope{From: s.domain + "/" + s.name, FromDID: did, FromStableID: s.stableID, To: "bob", ToDID: w.client.DID(), Type: "mail", Body: "hello",
		Timestamp: "2026-12-24T00:00:00Z", MessageID: fmt.Sprintf("aaaaaaaa-aaaa-4aaa-8aaa-%012d", len(w.messages))}
	signature, err := SignMessage(key, env)
	if err != nil {
		w.t.Fatal(err)
	}
	w.messages = append(w.messages, InboxMessage{MessageID: env.MessageID, ConversationID: "conversation", FromAlias: s.name, FromAddress: env.From, ToAlias: "bob", Body: env.Body,
		CreatedAt: env.Timestamp, FromDID: did, FromStableID: s.stableID, ToDID: env.ToDID, Signature: signature, SigningKeyID: did, SignedPayload: CanonicalJSON(env)})
}

func (w *readingWorld) registry(rw http.ResponseWriter, r *http.Request) {
	name := strings.TrimSuffix(r.Host, ".registry.test")
	w.mu.Lock()
	how, s := w.answers[name], w.senders[name]
	w.asked[name]++
	w.mu.Unlock()
	target, body, _ := strings.Cut(how, ":")
	at := "did"
	if strings.Contains(r.URL.Path, "/addresses/") {
		at = "address"
	}
	switch {
	case how == "silent":
		<-r.Context().Done()
		return
	case how == "drip":
		for r.Context().Err() == nil {
			_, _ = rw.Write([]byte(" "))
			rw.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Millisecond):
			}
		}
		return
	case target == at && body != "":
		_, _ = io.WriteString(rw, body)
		return
	}
	if s == nil {
		http.NotFound(rw, r)
		return
	}
	head := s.log[len(s.log)-1]
	switch {
	case at == "address" && strings.HasSuffix(r.URL.Path, "/"+s.name):
		_ = json.NewEncoder(rw).Encode(map[string]any{"address_id": "a", "domain": s.domain, "name": s.name, "did_aw": s.stableID, "current_did_key": head.NewDIDKey})
	case strings.HasSuffix(r.URL.Path, "/"+s.stableID+"/key"):
		_ = json.NewEncoder(rw).Encode(map[string]any{"did_aw": s.stableID, "current_did_key": head.NewDIDKey, "log_head": head})
	case strings.HasSuffix(r.URL.Path, "/"+s.stableID+"/log"):
		_ = json.NewEncoder(rw).Encode(s.log)
	default:
		http.NotFound(rw, r)
	}
}

// know gives s a home at its registry, under its first key.
func (w *readingWorld) know(s *readingSender) {
	w.t.Helper()
	pinFor(w.pins, s.id, s.id.oldDID)
	pin := w.pins.Pins[s.stableID]
	delete(w.pins.Addresses, pin.Address)
	pin.Address = s.domain + "/" + s.name
	w.pins.Addresses[pin.Address] = s.stableID
	saveKnown(w.t, w.pins, s.id, knownState{"https://" + s.registry, s.id.create, s.id.oldDID})
}

func shortReading(ctx context.Context) context.Context {
	return context.WithValue(WithSenderRosterRead(ctx), senderFailuresKey{}, &senderFailures{limit: readingLimit})
}

// read is the inbox: the status of each sender's mails, and how long it took.
func (w *readingWorld) read(ctx context.Context) (map[string]VerificationStatus, time.Duration) {
	w.t.Helper()
	started := time.Now()
	out, err := w.client.Inbox(ctx, InboxParams{KeepUndecryptable: true})
	took := time.Since(started)
	if err != nil || len(out.Messages) != len(w.messages) {
		w.t.Fatalf("the inbox: %v", err)
	}
	got := map[string]VerificationStatus{}
	for _, m := range out.Messages {
		if before, ok := got[m.FromAlias]; ok && before != m.VerificationStatus {
			w.t.Errorf("%s: %s and %s", m.FromAlias, before, m.VerificationStatus)
		}
		got[m.FromAlias] = m.VerificationStatus
	}
	return got, took
}

// However the registries of ten senders keep a reader waiting, the mail of the
// others comes checked, and the reading takes the time of one.
func TestOneSendersRegistryDoesNotHoldTheMailOfOthers(t *testing.T) {
	for _, how := range []string{"silent", "drip", "dns"} {
		for _, registries := range []int{1, 10, 2 * senderReadingAsks} {
			t.Run(fmt.Sprintf("%s, %d", how, registries), func(t *testing.T) {
				t.Parallel()
				w := newReadingWorld(t)
				for i := range registries {
					s := w.sender(fmt.Sprintf("hangs%d", i), how)
					for range max(10/registries, 1) {
						w.mail(s)
					}
				}
				w.mail(w.sender("own", ""))
				known := w.sender("known", "")
				w.know(known)
				w.mail(known)
				w.mail(w.sender("first", ""))
				command := shortReading(t.Context())
				got, took := w.read(command)
				if took > 2*readingLimit {
					t.Errorf("%s, %d registries: the reading took %s", how, registries, took)
				}
				for name, status := range got {
					want := VerifiedLegacy
					switch {
					case strings.HasPrefix(name, "hangs"):
						want = VerificationStale
					case name == "first" && registries > senderReadingAsks:
						continue // It may have to wait for the next reading.
					}
					if status != want {
						t.Errorf("%s, %d registries: the mail of %s is %s, want %s", how, registries, name, status, want)
					}
				}
				w.mu.Lock()
				if n := w.asked["hangs0"]; how != "dns" && n > 2 {
					t.Errorf("%s, %d registries: one that hangs was asked %d times", how, registries, n)
				}
				w.asked = map[string]int{}
				w.mu.Unlock()
				// The next page of the command does not ask them again.
				if _, took := w.read(command); took > readingLimit/2 {
					t.Errorf("%s, %d registries: the next page took %s", how, registries, took)
				}
				for name, n := range w.asked {
					if registries <= senderReadingAsks && strings.HasPrefix(name, "hangs") {
						t.Errorf("%s: %s was asked again %d times", how, name, n)
					}
				}
				// Half a minute later they are asked once more.
				failures := command.Value(senderFailuresKey{}).(*senderFailures)
				failures.since = failures.since.Add(-2 * senderFailureTime)
				w.answers["hangs0"] = ""
				if got, _ := w.read(command); registries == 1 && got["hangs0"] != VerifiedLegacy {
					t.Errorf("%s: answers again, and its mail is %s", how, got["hangs0"])
				}
			})
		}
	}
}

// A home that was not asked is not a silent one: whoever keeps the reader busy
// does not make the key that the home has since replaced good again.
func TestAHomeThatWasNotAskedVouchesForNoKey(t *testing.T) {
	t.Parallel()
	w := newReadingWorld(t)
	for i := range 2 * senderReadingAsks {
		w.mail(w.sender(fmt.Sprintf("hangs%d", i), "silent"))
	}
	changed := w.sender("changed", "")
	w.know(changed)
	next := seededKey(201)
	did := ComputeDIDKey(next.Public().(ed25519.PublicKey))
	changed.log = append(changed.log, signedDidKeyResolution(t, changed.key, &DidKeyResolution{DIDAW: changed.stableID, CurrentDIDKey: did,
		LogHead: &DidKeyEvidence{Seq: 2, Operation: "rotate_key", PreviousDIDKey: &changed.id.oldDID, NewDIDKey: did, PrevEntryHash: &changed.log[0].EntryHash,
			AuthorizedBy: changed.id.oldDID, Timestamp: "2026-11-02T00:00:00Z"}}).LogHead)
	w.mail(changed)
	if got, _ := w.read(shortReading(t.Context())); got["changed"] != IdentityMismatch {
		t.Errorf("mail under the replaced key, behind registries that hang: %s", got["changed"])
	}

	// Nor when the caller's own time was over before it could be asked, or is
	// over while it is.
	known, err := w.client.knownIdentity(changed.stableID)
	if err != nil || known.home == "" {
		t.Fatal(known, err)
	}
	signedBy := known.state.CurrentDIDKey
	w.answers["changed"] = "silent"
	for _, left := range []time.Duration{0, readingLimit / 10} {
		ctx, cancel := context.WithTimeout(shortReading(t.Context()), left)
		reading := w.client.withSenderReading(ctx, false)
		answer := w.client.senderKey(reading, w.client.addressRegistry(), known, known.home, changed.stableID, "", signedBy, "", true)
		cancel()
		if answer.status != VerificationStale || answer.silent {
			t.Errorf("a home that was not asked, or not in its own time (%s): %+v", left, answer)
		}
	}
	// And one that was, and is silent, vouches as the rule says.
	reading := w.client.withSenderReading(shortReading(t.Context()), false)
	answer := w.client.senderKey(reading, w.client.addressRegistry(), known, known.home, changed.stableID, "", signedBy, "", true)
	if answer.status != Verified || !answer.silent {
		t.Errorf("a home that is silent: %+v", answer)
	}
}

// An answer that names nobody, is broken or too large is none: a first mail waits,
// a sender that is known stays, and nobody is contradicted.
func TestAnAnswerThatNamesNobodyContradictsNobody(t *testing.T) {
	t.Parallel()
	for what, body := range map[string]string{
		"an object": "{}", "null": "null", "null fields": `{"did_aw":null,"current_did_key":null}`, "a list": "[]", "text": "<html>", "nothing": " ",
		"too large": `{"did_aw":"` + strings.Repeat("a", outsideAnswerMax) + `"}`,
	} {
		for _, at := range []string{"address", "did"} {
			for _, known := range []bool{false, true} {
				w := newReadingWorld(t)
				s := w.sender("alice", at+":"+body)
				if known {
					w.know(s)
				}
				w.mail(s)
				want := VerificationStale
				if known {
					want = VerifiedLegacy
				}
				if got, _ := w.read(shortReading(t.Context())); got["alice"] != want {
					t.Errorf("%s, %s, known %v: %s, want %s", at, what, known, got["alice"], want)
				}
			}
		}
	}
}

// The reader's own registry is read up to MaxResponseSize, another up to less.
func TestAnOutsideAnswerIsReadUpToItsLimit(t *testing.T) {
	w := newReadingWorld(t)
	w.sender("other", "did:"+strings.Repeat(" ", outsideAnswerMax)+"[]")
	w.sender("own", "did:"+strings.Repeat(" ", outsideAnswerMax)+"[]")
	registry := w.client.addressRegistry()
	if _, err := registry.fetchDIDLog(t.Context(), "https://own.registry.test", "did:aw:x"); err != nil {
		t.Errorf("the own registry: %v", err)
	}
	if _, err := registry.fetchDIDLog(t.Context(), "https://other.registry.test", "did:aw:x"); !errors.Is(err, ErrResponseTooLarge) {
		t.Errorf("another: %v", err)
	}
}

// Mails that are read one by one, as those that `mail sync` holds, take the time
// of one reading when all their senders are asked about first, and however often
// a registry keeps the reader waiting, the next sender's is asked in it.
func TestHeldMailsAreAskedAboutTogether(t *testing.T) {
	t.Parallel()
	w := newReadingWorld(t)
	var senders []ReceivedSender
	command := shortReading(t.Context())
	w.mail(w.sender("earlier", "silent"))
	w.read(command) // The time of the command is used up.
	w.messages = nil
	for i := range 10 {
		w.mail(w.sender(fmt.Sprintf("hangs%d", i), "silent"))
	}
	w.mail(w.sender("first", ""))
	for _, m := range w.messages {
		senders = append(senders, MailSender(m))
	}
	for range 2 {
		started := time.Now()
		ctx := w.client.AskSenders(command, senders)
		for _, m := range w.messages {
			out, err := w.client.Message(ctx, m.MessageID)
			if err != nil {
				t.Fatal(err)
			}
			want := VerificationStale
			if m.FromAlias == "first" {
				want = VerifiedLegacy
			}
			if got := out.Messages[0].VerificationStatus; got != want {
				t.Errorf("%s: %s", m.FromAlias, got)
			}
		}
		if took := time.Since(started); took > 2*readingLimit {
			t.Errorf("ten that hang and one: %s", took)
		}
	}
}
