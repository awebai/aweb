package awid

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strconv"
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
	heap     uint64 // The highest that a registry saw.
	logs     int    // How many histories were asked for.
	// logOf, when set, is the history that is told of a sender, by how many were
	// asked for.
	logOf func(s *readingSender, asked int) []*DidKeyEvidence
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
	if how == "refused" {
		return nil, &net.DNSError{Err: "connection refused", Name: name}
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
	seed := sha256.Sum256([]byte(name))
	key := ed25519.NewKeyFromSeed(seed[:])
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
	w.mailUnder(s, s.key)
}

func (w *readingWorld) mailUnder(s *readingSender, key ed25519.PrivateKey) {
	w.t.Helper()
	did := ComputeDIDKey(key.Public().(ed25519.PublicKey))
	env := &MessageEnvelope{From: s.domain + "/" + s.name, FromDID: did, FromStableID: s.stableID, To: "bob", ToDID: w.client.DID(), Type: "mail", Body: "hello",
		Timestamp: "2026-12-24T00:00:00Z", MessageID: fmt.Sprintf("aaaaaaaa-aaaa-4aaa-8aaa-%012d", len(w.messages))}
	signature, err := SignMessage(key, env)
	if err != nil {
		w.t.Fatal(err)
	}
	w.messages = append(w.messages, InboxMessage{MessageID: env.MessageID, ConversationID: "conversation", FromAlias: s.name, FromAddress: env.From, ToAlias: "bob", Body: env.Body,
		CreatedAt: env.Timestamp, FromDID: did, FromStableID: s.stableID, ToDID: env.ToDID, Signature: signature, SigningKeyID: did, SignedPayload: CanonicalJSON(env)})
}

// answer has a sender's registry answer how from now on.
func (w *readingWorld) answer(name, how string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.answers[name] = how
}

func (w *readingWorld) registry(rw http.ResponseWriter, r *http.Request) {
	name := strings.TrimSuffix(r.Host, ".registry.test")
	w.mu.Lock()
	how, s := w.answers[name], w.senders[name]
	for _, one := range w.senders { // Another ID may be at the same registry.
		if one.registry == r.Host && (strings.Contains(r.URL.Path, one.stableID) || strings.HasSuffix(r.URL.Path, "/addresses/"+one.name)) {
			how, s = w.answers[one.name], one
		}
	}
	w.asked[name]++
	var now runtime.MemStats
	runtime.ReadMemStats(&now)
	w.heap = max(w.heap, now.HeapAlloc)
	w.mu.Unlock()
	target, body, _ := strings.Cut(how, ":")
	at := "did"
	if strings.Contains(r.URL.Path, "/addresses/") {
		at = "address"
	}
	// What waits for a reader to leave breaks off then: a return would write an empty
	// 200, which a reader that is slow to leave takes for a broken answer.
	switch {
	case target == "after":
		// It takes its time, and then answers or breaks off.
		wait, end, _ := strings.Cut(body, ",")
		late, err := time.ParseDuration(wait)
		if err != nil {
			panic(err)
		}
		select {
		case <-r.Context().Done():
		case <-time.After(late):
		}
		if end == "break" {
			panic(http.ErrAbortHandler)
		}
	case how == "refused":
		panic(http.ErrAbortHandler)
	case how == "silent":
		<-r.Context().Done()
		panic(http.ErrAbortHandler)
	case strings.HasPrefix(how, "gone") && at == "address":
		rw.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(rw, `{"detail":{"code":"address_not_found","message":"Address not found"}}`)
		return
	case how == "gone, silent":
		<-r.Context().Done()
		panic(http.ErrAbortHandler)
	case target == at && body == "silent":
		<-r.Context().Done()
		panic(http.ErrAbortHandler)
	case target == at && body == "404":
		http.NotFound(rw, r)
		return
	case target == at && (body == "500" || body == "429"):
		status, _ := strconv.Atoi(body)
		http.Error(rw, "{}", status)
		return
	case how == "drip", target == at && body == "drip":
		for r.Context().Err() == nil {
			_, _ = rw.Write([]byte(" "))
			rw.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Millisecond):
			}
		}
		panic(http.ErrAbortHandler)
	case target == at && body != "":
		_, _ = io.WriteString(rw, body)
		return
	}
	if s == nil {
		http.NotFound(rw, r)
		return
	}
	head := s.log[len(s.log)-1]
	if strings.HasSuffix(r.URL.Path, "/log") {
		w.mu.Lock()
		w.logs++
		w.mu.Unlock()
	}
	switch {
	case at == "address" && strings.HasSuffix(r.URL.Path, "/"+s.name):
		_ = json.NewEncoder(rw).Encode(map[string]any{"address_id": "a", "domain": s.domain, "name": s.name, "did_aw": s.stableID, "current_did_key": head.NewDIDKey})
	case strings.HasSuffix(r.URL.Path, "/"+s.stableID+"/key"):
		_ = json.NewEncoder(rw).Encode(map[string]any{"did_aw": s.stableID, "current_did_key": head.NewDIDKey, "id_tree": map[string]any{"enrolled": false}, "log_head": head})
	case strings.HasSuffix(r.URL.Path, "/"+s.stableID+"/log"):
		log := s.log
		if w.logOf != nil {
			log = w.logOf(s, w.logs)
		}
		if how == "badlog" {
			bad := *log[0]
			bad.Signature = "x"
			log = append([]*DidKeyEvidence{&bad}, log[1:]...)
		}
		_ = json.NewEncoder(rw).Encode(log)
		if how == "large" || how == "toolong" {
			_, _ = io.WriteString(rw, largeLog)
		}
		if how == "toolong" {
			_, _ = io.WriteString(rw, largeLog)
		}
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

// rotate changes the key of s at its registry.
func (w *readingWorld) rotate(s *readingSender) {
	w.t.Helper()
	next := seededKey(201)
	did := ComputeDIDKey(next.Public().(ed25519.PublicKey))
	s.log = append(s.log, signedDidKeyResolution(w.t, s.key, &DidKeyResolution{DIDAW: s.stableID, CurrentDIDKey: did,
		LogHead: &DidKeyEvidence{Seq: 2, Operation: "rotate_key", PreviousDIDKey: &s.id.oldDID, NewDIDKey: did, PrevEntryHash: &s.log[0].EntryHash,
			AuthorizedBy: s.id.oldDID, Timestamp: "2026-11-02T00:00:00Z"}}).LogHead)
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
				w.answer("hangs0", "")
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
	w.rotate(changed)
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
	w.answer("changed", "silent")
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
		"broken text": `{"did_aw":"\ud800","current_did_key":"\ud800"}`,
		"too large":   `{"did_aw":"` + strings.Repeat("a", outsideAnswerMax) + `"}`,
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
				if known && (what != "too large" || at == "address") {
					want = VerifiedLegacy // More than the reader reads is an answer, and no silence.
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
	w.sender("other", "did:"+strings.Repeat(" ", outsideAnswerMax)+"[{}]")
	w.sender("own", "did:"+strings.Repeat(" ", outsideAnswerMax)+"[{}]")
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

// What a home does not answer about one identity says nothing about another there:
// a key that has been replaced is not good again because of it.
func TestAFailureAboutOneIdentityIsNotTheHomesSilence(t *testing.T) {
	t.Parallel()
	for what, body := range map[string]string{"too large": `[{"seq":` + strings.Repeat(" ", outsideAnswerMax) + `1}]`, "nobody": "{}", "an error": "500", "without an end": "drip"} {
		for _, known := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, known %v", what, known), func(t *testing.T) {
				t.Parallel()
				w := newReadingWorld(t)
				changed := w.sender("changed", "")
				w.know(changed)
				w.rotate(changed)
				other := w.sender("other", "did:"+body)
				other.registry = changed.registry
				w.mail(other)
				theirs := w.messages
				// In one reading, and by one mail after another.
				for _, together := range []bool{true, false} {
					for key, want := range map[string]VerificationStatus{"the replaced key": IdentityMismatch, "the present key": VerifiedLegacy} {
						w.pins.Pins, w.pins.Addresses = map[string]*Pin{}, map[string]string{}
						if known {
							w.know(other)
						}
						w.know(changed)
						w.messages = nil
						if w.mail(changed); key == "the present key" {
							w.messages = nil
							w.mailUnder(changed, seededKey(201))
						}
						own := w.messages
						command := shortReading(t.Context())
						if w.messages = theirs; together {
							w.messages = append(slices.Clone(theirs), own...)
						} else {
							w.read(command)
							w.messages = own
						}
						if got, _ := w.read(command); got["changed"] != want {
							t.Errorf("together %v: mail under %s is %s, want %s", together, key, got["changed"], want)
						}
					}
				}
			})
		}
	}
}

// Mails that come one by one, each of an accepted sender whose home hangs, do not
// add up either: past a limit they wait. What is held is then asked together.
func TestHomesThatHangDoNotAddUp(t *testing.T) {
	t.Parallel()
	w := newReadingWorld(t)
	for i := range 10 {
		s := w.sender(fmt.Sprintf("hangs%d", i), "silent")
		w.know(s)
		w.mail(s)
	}
	good := w.sender("good", "")
	w.know(good)
	w.mail(good)
	w.mail(w.sender("own", ""))
	all, command, started := w.messages, shortReading(t.Context()), time.Now()
	var senders []ReceivedSender
	for _, m := range all {
		w.messages = []InboxMessage{m}
		senders = append(senders, MailSender(m))
		out, err := w.client.Inbox(command, InboxParams{})
		if err != nil {
			t.Fatal(err)
		}
		// The first is asked about, and does not answer. The good one is not asked.
		status, leftOut := out.Messages[0].VerificationStatus, out.Messages[0].LeftOut()
		if m.FromAlias == "own" && status != VerifiedLegacy || leftOut != (status == VerificationStale) ||
			m.FromAlias == "hangs0" && leftOut || m.FromAlias == "good" && !leftOut {
			t.Errorf("the mail of %s: %s, left out %v", m.FromAlias, status, leftOut)
		}
	}
	if took := time.Since(started); took > 4*readingLimit {
		t.Errorf("ten homes that hang, one mail after another: %s", took)
	}
	w.messages = all
	started = time.Now()
	ctx := w.client.AskSenders(command, senders)
	if got, _ := w.read(ctx); got["good"] != VerifiedLegacy {
		t.Errorf("a good home after them, asked together: %s", got["good"])
	}
	if took := time.Since(started); took > 2*readingLimit {
		t.Errorf("asked together: %s", took)
	}
}

// An accepted sender whose home hangs is asked about once in half a minute, and
// the key of the saved state stands meanwhile.
func TestAHomeThatFailedAboutAnIdentityIsNotAskedAgainAtOnce(t *testing.T) {
	t.Parallel()
	w := newReadingWorld(t)
	s := w.sender("hangs", "did:silent")
	w.know(s)
	w.mail(s)
	command := shortReading(t.Context())
	for page := range 3 {
		w.mu.Lock()
		w.asked = map[string]int{}
		w.mu.Unlock()
		got, _ := w.read(command)
		if got["hangs"] != VerifiedLegacy {
			t.Errorf("page %d: %s", page, got["hangs"])
		}
		// The address, which answers, is asked for on each page.
		w.mu.Lock()
		if n := w.asked["hangs"]; page > 0 && n > 1 {
			t.Errorf("page %d: %d questions", page, n)
		}
		w.mu.Unlock()
	}
}

// The reader's own registry holds others too: what it does not answer about one
// is not its silence about another, and does not add up without a limit.
func TestTheOwnRegistryHoldsOthersToo(t *testing.T) {
	const limit = 400 * time.Millisecond
	t.Setenv(APITimeoutEnvVar, limit.String())
	w := newReadingWorld(t)
	changed := w.sender("changed", "")
	changed.registry = "own.registry.test"
	w.know(changed)
	w.rotate(changed)
	hangs := func(i int) {
		other := w.sender(fmt.Sprintf("hangs%d", i), "did:silent")
		other.registry = changed.registry
		w.mail(other)
	}
	hangs(0)
	w.mail(changed)
	if got, _ := w.read(WithSenderRosterRead(t.Context())); got["changed"] != IdentityMismatch {
		t.Errorf("mail under the replaced key, after one that the own registry does not answer about: %s", got["changed"])
	}
	for i := range 11 {
		hangs(i + 1)
	}
	if _, took := w.read(WithSenderRosterRead(t.Context())); took > 6*limit {
		t.Errorf("twelve that the own registry does not answer about: %s", took)
	}
}

// largeLog follows a history that is as large as one may be.
var largeLog = strings.Repeat(" ", outsideAnswerMax-4096)

// One registry that answers at once, with the largest histories, for two hundred
// senders: what a reading keeps has a limit, and a good home beside them is asked.
func TestWhatAReadingKeepsHasALimit(t *testing.T) {
	w := newReadingWorld(t)
	for i := range 200 {
		s := w.sender(fmt.Sprintf("large%d", i), "large")
		s.registry = "large.registry.test"
		w.rotate(s) // One key alone is proved without the history.
		w.mailUnder(s, seededKey(201))
	}
	good := w.sender("good", "large")
	w.know(good)
	w.rotate(good)
	w.mailUnder(good, seededKey(201))
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	w.heap = 0
	// Time enough for each check, whatever the machine: only the room is short.
	got, took := w.read(context.WithValue(WithSenderRosterRead(t.Context()), senderFailuresKey{}, &senderFailures{limit: 10 * time.Minute}))
	held, waits := (w.heap-min(w.heap, before.HeapAlloc))>>20, 0
	for name, status := range got {
		if strings.HasPrefix(name, "large") && status == VerificationStale {
			waits++
		} else if status != VerifiedLegacy {
			t.Errorf("%s: %s", name, status)
		}
	}
	t.Logf("200 senders with the largest histories: %d MB at the highest, %s, %d of them wait", held, took, waits)
	if held > 200 || waits > 0 {
		t.Errorf("a reading held %d MB, and %d wait", held, waits)
	}
}

// A small answer has a small limit: only a history may be large.
func TestOnlyAHistoryMayBeLarge(t *testing.T) {
	w := newReadingWorld(t)
	w.sender("other", "address:"+strings.Repeat(" ", 100<<10)+"{}")
	registry := w.client.addressRegistry()
	if _, err := registry.resolveAddressFresh(t.Context(), "other.example", "other", true); !errors.Is(err, ErrResponseTooLarge) {
		t.Errorf("an address of 100 KB: %v", err)
	}
}

// What is kept for the rest is not kept for known senders, a refused answer gives
// its room back, and a question that had none may be asked when there is some.
func TestTheRoomOfAReading(t *testing.T) {
	w := newReadingWorld(t)
	other, known := w.sender("other", ""), w.sender("known", "")
	registry := w.client.addressRegistry()
	reading := w.client.withSenderReading(shortReading(t.Context()), false)
	room := senderReadingOf(reading)
	ask := func(ctx context.Context, s *readingSender) error {
		_, err := registry.fetchDIDLog(ctx, "https://"+s.registry, s.stableID)
		return err
	}
	room.kept.Store(senderReadingKeeps)
	if err := ask(reading, other); !errors.Is(err, errNotAsked) {
		t.Errorf("no room: %v", err)
	}
	if left := room.kept.Load(); left != senderReadingKeeps {
		t.Errorf("a refused answer kept %d bytes", left-senderReadingKeeps)
	}
	if err := ask(knownSender(reading), known); err != nil {
		t.Errorf("a known sender's: %v", err)
	}
	room.kept.Store(0)
	if err := ask(reading, other); err != nil {
		t.Errorf("room again: %v", err)
	}
}

// The check of histories has a time too, of each kind its own.
func TestTheCheckOfHistoriesHasItsTime(t *testing.T) {
	w := newReadingWorld(t)
	ctx := w.client.withSenderReading(shortReading(t.Context()), false)
	reading, checks := senderReadingOf(ctx), 0
	check := func() ([]DidKeyEvidence, *StableIdentityVerification) {
		checks++
		return nil, &StableIdentityVerification{Outcome: StableIdentityVerified}
	}
	reading.checked.Store(int64(readingLimit))
	if _, result := reading.checkLog(ctx, "https://other.registry.test", "did:aw:x", nil, check); checks != 0 || silent(result) || !reading.leftOut.Load() {
		t.Errorf("no time left: %d checks, %+v", checks, result)
	}
	reading.checkLog(knownSender(ctx), "https://other.registry.test", "did:aw:x", nil, check)
	reading.checkLog(ctx, "https://own.registry.test", "did:aw:x", nil, check)
	if checks != 2 {
		t.Errorf("a known sender's and one at the own registry: %d checks", checks)
	}
}

// A history longer than this reader reads is an answer, and no silence of the
// home: the mail of its owner waits whatever its key, and nothing is written. It is
// not asked for again at once, nor is one that is wrong.
func TestAHistoryThatIsTooLongIsNoSilence(t *testing.T) {
	for how, c := range map[string]struct {
		known    bool
		first    VerificationStatus
		reported string
	}{"toolong": {true, VerificationStale, "too long"}, "badlog": {false, IdentityMismatch, "wrong"}} {
		w := newReadingWorld(t)
		s := w.sender("alice", how)
		if c.known {
			w.know(s)
		}
		w.rotate(s)
		if c.known {
			head, again := s.log[1], ComputeDIDKey(s.key.Public().(ed25519.PublicKey))
			s.log = append(s.log, signedDidKeyResolution(t, seededKey(201), &DidKeyResolution{DIDAW: s.stableID, CurrentDIDKey: again,
				LogHead: &DidKeyEvidence{Seq: 3, Operation: "rotate_key", PreviousDIDKey: &head.NewDIDKey, NewDIDKey: again, PrevEntryHash: &head.EntryHash,
					AuthorizedBy: head.NewDIDKey, Timestamp: "2026-11-03T00:00:00Z"}}).LogHead)
		}
		command := shortReading(t.Context())
		for range 3 {
			for _, key := range []ed25519.PrivateKey{s.key, seededKey(201)} {
				w.messages = nil
				w.mailUnder(s, key)
				if got, _ := w.read(command); got["alice"] != c.first {
					t.Errorf("a history that is %s: %s", c.reported, got["alice"])
				}
			}
		}
		if w.logs != 1 {
			t.Errorf("a history that is %s was asked for %d times", c.reported, w.logs)
		}
		if state := checkpointsOf(t, w.pins)["https://"+s.registry][s.stableID]; c.known && state.Seq != 1 || !c.known && state != nil {
			t.Errorf("a history that is %s: written %+v", c.reported, state)
		}
	}
}

// A chat message that comes live from a sender whom there was no time to ask about
// is shown as not checked, whatever its key, and nothing is kept from it: no key to
// encrypt to, no home and no entry.
func TestALiveChatMessageThatWasLeftOutLeavesNothing(t *testing.T) {
	for name, c := range map[string]struct {
		known, changed, next bool
		want                 VerificationStatus // When there is time.
	}{
		"a first message": {want: VerifiedLegacy}, "a known sender's": {known: true, want: VerifiedLegacy},
		"under a replaced key": {known: true, changed: true, want: IdentityMismatch}, "under the next key": {known: true, changed: true, next: true, want: VerifiedLegacy},
	} {
		w := newReadingWorld(t)
		from := w.sender("alice", "")
		key := from.key
		if c.known {
			w.know(from)
		}
		if c.changed {
			w.rotate(from)
		}
		if c.next {
			key = seededKey(201)
		}
		message := func() *ChatMessage {
			did := ComputeDIDKey(key.Public().(ed25519.PublicKey))
			env := &MessageEnvelope{From: from.domain + "/" + from.name, FromDID: did, FromStableID: from.stableID, To: "bob", ToDID: w.client.DID(), Type: "chat", Body: "hello",
				Timestamp: "2026-12-24T00:00:00Z", MessageID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}
			signature, err := SignMessage(key, env)
			if err != nil {
				t.Fatal(err)
			}
			return &ChatMessage{MessageID: env.MessageID, ConversationID: "session", FromAgent: from.name, FromAddress: env.From, Body: env.Body, Timestamp: env.Timestamp,
				FromDID: did, FromStableID: from.stableID, ToDID: env.ToDID, Signature: signature, SigningKeyID: did, SignedPayload: CanonicalJSON(env)}
		}
		before, err := w.pins.Encode()
		if err != nil {
			t.Fatal(err)
		}
		command := shortReading(t.Context())
		failures := command.Value(senderFailuresKey{}).(*senderFailures)
		failures.begin(time.Now())
		failures.left, failures.knownLeft = 0, 0
		m := message()
		if err := w.client.VerifyReceivedChatMessage(command, m, "session"); err != nil {
			t.Fatal(err)
		}
		after, err := w.pins.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if m.VerificationStatus != VerificationStale || m.checked.Trusted() || !bytes.Equal(before, after) {
			t.Errorf("%s: %s, for its key %s; the store changed: %v", name, m.VerificationStatus, m.checked, !bytes.Equal(before, after))
		}
		// The same message where there is time, so that it is the time that decides.
		if m = message(); w.client.VerifyReceivedChatMessage(shortReading(t.Context()), m, "session") != nil || m.VerificationStatus != c.want {
			t.Errorf("%s, with time: %s, want %s", name, m.VerificationStatus, c.want)
		}
	}
}

// A machine that sleeps while it asks was not listening: the home is not silent
// for that, whatever came to nothing meanwhile, and it is asked again at the next look.
// An answer that came all the same counts.
func TestAReaderThatWasHeldUpHeardNoSilence(t *testing.T) {
	forms := []string{"did:silent", "did:drip", "did: ", "did:500", "did:429", "did:{}", "did:404", ""}
	for i, how := range slices.Concat(forms, forms) {
		own := i >= len(forms)
		if own {
			t.Setenv(APITimeoutEnvVar, readingLimit.String())
		}
		w := newReadingWorld(t)
		s := w.sender("alice", how)
		if own {
			s.registry = "own.registry.test"
		}
		w.know(s)
		w.rotate(s)
		command := shortReading(t.Context())
		// The wall clock goes on by a minute between the two looks at it.
		failures, looks := command.Value(senderFailuresKey{}).(*senderFailures), 0
		failures.wall = func() time.Time {
			looks++
			return time.Now().Add(time.Duration(looks) * time.Minute)
		}
		read := func(key ed25519.PrivateKey) (VerificationStatus, bool) {
			w.messages = nil
			w.mailUnder(s, key)
			out, err := w.client.Inbox(command, InboxParams{})
			if err != nil {
				t.Fatal(err)
			}
			return out.Messages[0].VerificationStatus, out.Messages[0].LeftOut()
		}
		want, wantLeftOut := VerificationStale, how != "did:404"
		if how == "" {
			want, wantLeftOut = IdentityMismatch, false
		}
		if got, leftOut := read(s.key); got != want || leftOut != wantLeftOut {
			t.Errorf("own %v, %q: the replaced key, by a machine that slept: %s, left out %v", own, how, got, leftOut)
		}
		if how == "" {
			if got, leftOut := read(seededKey(201)); got != VerifiedLegacy || leftOut {
				t.Errorf("own %v: the present key, by a machine that slept: %s, left out %v", own, got, leftOut)
			}
		}
		// Awake, and the home answers: nothing was remembered against it.
		failures.wall = nil
		w.answer("alice", "")
		if got, _ := read(s.key); got != IdentityMismatch {
			t.Errorf("own %v, %q: the replaced key, awake: %s", own, how, got)
		}
		if got, _ := read(seededKey(201)); got != VerifiedLegacy {
			t.Errorf("own %v, %q: the present key, awake: %s", own, how, got)
		}
	}
}

// DNS or a registry that refuses at once costs no time, so it is asked again at the
// next look, and mail that waited for it does not wait on when it is back.
func TestWhatRefusesAtOnceIsAskedAgain(t *testing.T) {
	for _, known := range []bool{false, true} {
		w := newReadingWorld(t)
		s := w.sender("alice", "refused")
		if known {
			w.know(s)
		}
		w.mail(s)
		command, want := shortReading(t.Context()), VerificationStale
		if known {
			want = VerifiedLegacy // By the key of the saved state.
		}
		if got, _ := w.read(command); got["alice"] != want {
			t.Errorf("known %v, refused: %s", known, got["alice"])
		}
		w.answer("alice", "")
		if got, _ := w.read(command); got["alice"] != VerifiedLegacy {
			t.Errorf("known %v, back again: %s", known, got["alice"])
		}
	}
}

// A reader that must not stand still gives a registry that hangs a moment, once in
// half a minute. What it left out is asked beforehand with the full time, and then
// judged without a wait.
func TestAQuickReaderDoesNotStandStill(t *testing.T) {
	for _, known := range []bool{false, true} {
		w := newReadingWorld(t)
		hangs, good := w.sender("hangs", "silent"), w.sender("good", "")
		if known {
			w.know(hangs)
			w.know(good)
		}
		w.mail(hangs)
		w.mail(good)
		w.mail(w.sender("own", ""))
		command := WithQuickSenders(WithSenderRosterRead(t.Context()))
		for look, most := range []time.Duration{quickSenderTime * 3 / 2, quickSenderTime / 2} {
			out, started := (*InboxResponse)(nil), time.Now()
			out, err := w.client.Inbox(command, InboxParams{})
			if err != nil {
				t.Fatal(err)
			}
			if took := time.Since(started); took > most {
				t.Errorf("known %v, look %d: %s", known, look, took)
			}
			for _, m := range out.Messages {
				if m.FromAlias == "hangs" && !m.LeftOut() || m.FromAlias == "own" && m.VerificationStatus != VerifiedLegacy {
					t.Errorf("known %v, look %d: %s is %s, left out %v", known, look, m.FromAlias, m.VerificationStatus, m.LeftOut())
				}
			}
		}
		asked := w.client.AskSenders(WithQuickSenders(shortReading(t.Context())), []ReceivedSender{MailSender(w.messages[0])})
		w.messages = w.messages[:1]
		want := VerificationStale
		if known {
			want = VerifiedLegacy // It had its full time, and is silent.
		}
		started := time.Now()
		if got, _ := w.read(asked); got["hangs"] != want || time.Since(started) > quickSenderTime/2 {
			t.Errorf("known %v, asked beforehand: %s, %s", known, got["hangs"], time.Since(started))
		}
	}
}

// Asked beforehand or not, a history that does not go on from the saved state is
// found when the mail is judged.
func TestAForkIsFoundWhenItWasAskedAboutBeforehand(t *testing.T) {
	w := newReadingWorld(t)
	s := w.sender("alice", "")
	w.know(s)
	w.rotate(s)
	pinFor(w.pins, s.id, s.id.oldDID)
	saveKnown(t, w.pins, s.id, knownState{"https://" + s.registry, s.log[1], ComputeDIDKey(seededKey(201).Public().(ed25519.PublicKey))})
	// The registry tells another change of the first key, and one more.
	fork := func(from *DidKeyEvidence, signer, next ed25519.PrivateKey, seq int) *DidKeyEvidence {
		did := ComputeDIDKey(next.Public().(ed25519.PublicKey))
		return signedDidKeyResolution(t, signer, &DidKeyResolution{DIDAW: s.stableID, CurrentDIDKey: did, LogHead: &DidKeyEvidence{Seq: seq, Operation: "rotate_key",
			PreviousDIDKey: &from.NewDIDKey, NewDIDKey: did, PrevEntryHash: &from.EntryHash, AuthorizedBy: from.NewDIDKey, Timestamp: fmt.Sprintf("2026-11-0%dT00:00:00Z", seq+1)}}).LogHead
	}
	second := fork(s.log[0], s.key, seededKey(202), 2)
	s.log = []*DidKeyEvidence{s.log[0], second, fork(second, seededKey(202), seededKey(203), 3)}
	w.mailUnder(s, seededKey(203))
	for _, beforehand := range []bool{true, false} {
		ctx := shortReading(t.Context())
		if beforehand {
			ctx = w.client.AskSenders(ctx, []ReceivedSender{MailSender(w.messages[0])})
			// To ask takes nothing for known.
			registry := w.client.addressRegistry()
			if head := registry.headCache[headCacheKey("https://"+s.registry, s.stableID)]; head != nil && head.Seq != 2 {
				t.Errorf("asked beforehand, and taken for known: %+v", head)
			}
		}
		if got, _ := w.read(ctx); got["alice"] != IdentityMismatch {
			t.Errorf("a fork, asked beforehand %v: %s", beforehand, got["alice"])
		}
	}
}

// What was checked of one history says nothing of another that is told for the
// same identity: the reader's own registry is asked for each row.
func TestACheckedHistoryStandsForItselfAlone(t *testing.T) {
	for _, at := range []string{"own.registry.test", "outside.registry.test"} {
		w := newReadingWorld(t)
		s := w.sender("ann", "")
		s.registry = at
		w.know(s)
		w.rotate(s)
		second, never := s.log[1], seededKey(222)
		neverDID := ComputeDIDKey(never.Public().(ed25519.PublicKey))
		between := *second
		between.NewDIDKey, between.Timestamp, between.EntryHash, between.Signature, between.Seq = neverDID, "2026-11-01T12:00:00Z", "00", "x", 99
		last := *second
		last.PreviousDIDKey, last.AuthorizedBy = &neverDID, neverDID
		w.logOf = func(s *readingSender, asked int) []*DidKeyEvidence {
			if asked == 1 {
				return s.log
			}
			return []*DidKeyEvidence{s.log[0], &between, &last}
		}
		dated := func(key ed25519.PrivateKey) {
			w.mailUnder(s, key)
			m := &w.messages[len(w.messages)-1]
			m.CreatedAt = "2026-11-01T18:00:00Z" // From before the change of key.
		}
		dated(s.key)
		dated(never)
		out, err := w.client.Inbox(shortReading(t.Context()), InboxParams{})
		if err != nil {
			t.Fatal(err)
		}
		if first, second := out.Messages[0].VerificationStatus, out.Messages[1].VerificationStatus; first != VerifiedLegacy || second.Trusted() {
			t.Errorf("at %s: under the earlier key %s, under one that was never the identity's %s", at, first, second)
		}
	}
}

// An owner who changes the key between the question for it and the one for the
// history does not have a wrong history: nothing is remembered against it.
func TestAKeyThatChangesBetweenTwoQuestionsIsNotRemembered(t *testing.T) {
	w := newReadingWorld(t)
	s := w.sender("ann", "")
	w.know(s)
	w.rotate(s)
	between, next := seededKey(222), seededKey(223)
	change := func(from *DidKeyEvidence, signer, to ed25519.PrivateKey) *DidKeyEvidence {
		did := ComputeDIDKey(to.Public().(ed25519.PublicKey))
		return signedDidKeyResolution(t, signer, &DidKeyResolution{DIDAW: s.stableID, CurrentDIDKey: did, LogHead: &DidKeyEvidence{Seq: from.Seq + 1, Operation: "rotate_key",
			PreviousDIDKey: &from.NewDIDKey, NewDIDKey: did, PrevEntryHash: &from.EntryHash, AuthorizedBy: from.NewDIDKey, Timestamp: fmt.Sprintf("2026-11-0%dT00:00:00Z", from.Seq+1)}}).LogHead
	}
	// Twice, so that the new key is proved by the history alone.
	third := change(s.log[1], seededKey(201), between)
	after := append(slices.Clone(s.log), third, change(third, between, next))
	w.logOf = func(*readingSender, int) []*DidKeyEvidence { return after }
	command := shortReading(t.Context())
	w.mail(s) // Under an earlier key, so that the history is asked for.
	w.read(command)
	s.log = after
	w.messages = nil
	w.mailUnder(s, next)
	registry := w.client.addressRegistry() // As a client that is opened now.
	registry.keyCache, registry.forcedReads = map[string]cachedValue[*DidKeyResolution]{}, map[string]forcedRegistryRead{}
	if got, _ := w.read(command); got["ann"] != VerifiedLegacy {
		t.Errorf("mail under the new key, a moment later: %s", got["ann"])
	}
}

// Every second that a registry takes is counted, for mail that comes one by one:
// whether it hangs, breaks off or answers in the end. Of an accepted sender's home
// only what hangs or breaks off is, so one that answers takes nothing from the next.
func TestTheTimeThatRegistriesTakeIsCounted(t *testing.T) {
	const late = 150 * time.Millisecond
	for name, c := range map[string]struct {
		quick, known, answers bool
		most                  time.Duration
		good                  bool // An honest one after them is still asked.
	}{
		"the loop, breaks off":                         {quick: true, most: quickSenderTime * 2},
		"the loop, a home breaks off":                  {quick: true, known: true, most: quickSenderTime * 2},
		"the loop, answers late":                       {quick: true, answers: true, most: quickSenderTime * 2},
		"the loop, a home answers late":                {quick: true, known: true, answers: true, most: quickSenderTime * 2},
		"an ordinary reader, breaks off":               {most: readingLimit * 3 / 2},
		"an ordinary reader, a home breaks off":        {known: true, most: readingLimit * 5 / 2},
		"an ordinary reader, answers late":             {answers: true, most: readingLimit * 3 / 2},
		"an ordinary reader, a home that answers late": {known: true, answers: true, most: time.Minute, good: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newReadingWorld(t)
			how := "after:" + late.String() + ",break"
			if c.answers {
				how = "after:" + late.String()
			}
			good := w.sender("good", "")
			w.know(good)
			command := shortReading(t.Context())
			if c.quick {
				command = WithQuickSenders(command)
			}
			started := time.Now()
			for i := range 30 { // 4.5 s at the least, were nothing counted.
				s := w.sender(fmt.Sprintf("late%d", i), how)
				if c.known {
					w.know(s)
				}
				w.messages = nil
				w.mail(s)
				w.read(command)
			}
			if took := time.Since(started); took > c.most {
				t.Errorf("thirty mails, one by one: %s", took)
			}
			w.messages = nil
			w.mail(good)
			if got, _ := w.read(command); c.good && got["good"] != VerifiedLegacy {
				t.Errorf("the next accepted sender's: %s", got["good"])
			}
		})
	}
}

// The owner changes the key while the sender of a held mail is asked about, and
// the loop reads a mail under the new key and saves it. The answers from before are
// older than what is known now, so the home is asked again, and does not
// contradict itself.
func TestAnswersOlderThanWhatIsKnownAreAskedForAgain(t *testing.T) {
	for _, silent := range []bool{false, true} {
		w := newReadingWorld(t)
		s := w.sender("ann", "")
		w.know(s)
		w.mail(s) // Under the first key, and theirs then.
		held := w.messages
		held[0].CreatedAt = "2026-11-01T18:00:00Z"
		asked := w.client.AskSenders(shortReading(t.Context()), []ReceivedSender{MailSender(held[0])})
		w.rotate(s)
		w.messages = nil
		w.mailUnder(s, seededKey(201))
		registry := w.client.addressRegistry() // As the loop's client, which is another.
		registry.keyCache, registry.forcedReads = map[string]cachedValue[*DidKeyResolution]{}, map[string]forcedRegistryRead{}
		if got, _ := w.read(shortReading(t.Context())); got["ann"] != VerifiedLegacy {
			t.Fatalf("the loop's mail: %s", got["ann"])
		}
		registry.keyCache, registry.forcedReads = map[string]cachedValue[*DidKeyResolution]{}, map[string]forcedRegistryRead{}
		want := VerifiedLegacy
		if silent {
			w.answer("ann", "silent")
			want = VerificationStale
		}
		w.messages = held
		out, err := w.client.Inbox(asked, InboxParams{})
		if err != nil {
			t.Fatal(err)
		}
		if got := out.Messages[0]; got.VerificationStatus != want || got.LeftOut() != silent {
			t.Errorf("the held mail, the home silent now %v: %s, left out %v; want %s", silent, got.VerificationStatus, got.LeftOut(), want)
		}
	}
}

// What a page's own mail moves makes its answers no older: nobody is asked twice.
func TestAPageAsksOnceThoughItsMailMovesWhatIsKnown(t *testing.T) {
	w := newReadingWorld(t)
	s := w.sender("ann", "")
	w.know(s)
	w.rotate(s)
	w.mailUnder(s, seededKey(201))
	w.mailUnder(s, seededKey(201))
	w.mail(w.sender("other", ""))
	if got, _ := w.read(WithQuickSenders(shortReading(t.Context()))); got["ann"] != VerifiedLegacy {
		t.Errorf("the page: %s", got["ann"])
	}
	if n := w.asked["ann"]; n > 3 { // The address, the key and the history.
		t.Errorf("asked %d times", n)
	}
}

// Mail of which a question was left out waits, and is never settled for good: also
// when the registry answers that the sender's address is gone, which settles it
// where nothing was left out.
func TestLeftOutIsNeverSettledForGood(t *testing.T) {
	for name, c := range map[string]struct {
		known  bool
		silent bool // The home does not answer; the address's registry does.
	}{
		"a first mail": {}, "a known sender": {known: true}, "a known sender whose home hangs": {known: true, silent: true},
	} {
		w := newReadingWorld(t)
		s := w.sender("ann", "")
		if c.known {
			w.know(s)
		}
		w.rotate(s) // The mail is under the replaced key, so that the home decides.
		w.answer("ann", "gone")
		if c.silent {
			w.answer("ann", "gone, silent")
		}
		w.mail(s)
		for look := range 2 {
			ctx := WithQuickSenders(shortReading(t.Context()))
			if look == 1 { // No time is left at all.
				failures := ctx.Value(senderFailuresKey{}).(*senderFailures)
				failures.begin(time.Now())
				failures.left, failures.knownLeft, failures.quickLeft = 0, 0, 0
			}
			out, err := w.client.Inbox(ctx, InboxParams{})
			if err != nil {
				t.Fatal(err)
			}
			if m := out.Messages[0]; m.LeftOut() && !m.AwaitsEvidence() || look == 1 && !m.LeftOut() || c.silent && !m.LeftOut() {
				t.Errorf("%s, look %d: %s, left out %v, awaits evidence %v", name, look, m.VerificationStatus, m.LeftOut(), m.AwaitsEvidence())
			}
		}
	}
	// Whatever else marks a message as settled.
	m := InboxMessage{VerificationStatus: VerificationStale, leftOut: true}
	m.marks.nothingUnread = true
	if !m.AwaitsEvidence() {
		t.Error("left out, and settled for good")
	}
}

// `aweb mail serve` runs for weeks and for many people, outside the scope of a
// command, which keeps what is read of a team. The time that it gives to outside
// registries is one all the same, for each of its connections.
func TestAReaderOutsideACommandCountsItsTimeToo(t *testing.T) {
	w := newReadingWorld(t)
	connection := WithQuickSenders(t.Context())
	started := time.Now()
	for i := range 6 {
		s := w.sender(fmt.Sprintf("hangs%d", i), "silent")
		w.know(s)
		w.messages = nil
		w.mail(s)
		w.read(connection)
	}
	if took := time.Since(started); took > 2*quickSenderTime {
		t.Errorf("six mails, one by one: %s", took)
	}
	if connection.Value(senderRosterScopeKey{}) != nil {
		t.Error("it keeps what it reads of a team")
	}
}

// What a reader that runs for weeks remembers has a bound in number, and goes with
// the half minute.
func TestWhatIsRememberedOfFailuresHasABound(t *testing.T) {
	failures, now := newSenderFailures(), time.Now()
	failures.begin(now)
	for i := range 3 * senderFailuresKept {
		failures.add(fmt.Sprintf("registry %d", i), errors.New("silent"))
	}
	if n := len(failures.failed); n != senderFailuresKept {
		t.Errorf("%d are remembered", n)
	}
	if failures.of("registry 0") == nil || failures.of(fmt.Sprintf("registry %d", senderFailuresKept)) != nil {
		t.Error("the first are remembered, and no more")
	}
	failures.begin(now.Add(senderFailureTime + time.Second))
	if n := len(failures.failed); n != 0 {
		t.Errorf("half a minute later: %d", n)
	}
}

// That others have used up their time takes nothing from known senders in the loop
// either, for a question and for the check of a history.
func TestKnownSendersAreAskedWhenTheOthersTimeIsGone(t *testing.T) {
	for _, quick := range []bool{true, false} {
		w := newReadingWorld(t)
		s := w.sender("ann", "")
		w.know(s)
		w.rotate(s)
		w.mail(s) // Under an earlier key: the history is asked for and checked.
		w.messages[0].CreatedAt = "2026-11-01T18:00:00Z"
		ctx := shortReading(t.Context())
		if quick {
			ctx = WithQuickSenders(ctx)
		}
		failures := ctx.Value(senderFailuresKey{}).(*senderFailures)
		failures.begin(time.Now())
		failures.left = 0
		if got, _ := w.read(ctx); got["ann"] != VerifiedLegacy {
			t.Errorf("quick %v: %s", quick, got["ann"])
		}
	}
}

// A lookup that was not asked for want of time is no failure of the domain's DNS:
// the person is told what DNS said when it is asked.
func TestALookupThatWasNotAskedIsNoFailure(t *testing.T) {
	registry := newReadingWorld(t).client.addressRegistry()
	registry.noteLookup("ann.example", errNotAsked)
	registry.noteLookup("ann.example", &net.DNSError{Err: "refused", Name: "ann.example"})
	if failed := registry.failedLookup("ann.example"); failed == nil || !strings.Contains(failed.Failure, "refused") {
		t.Errorf("remembered: %+v", failed)
	}
}
