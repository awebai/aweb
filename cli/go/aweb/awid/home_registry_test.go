package awid

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// One ID, one home registry (docs/trust-model.md): for a sender with an address that is known or new, and for one
// without.

const (
	knownA = "https://a.registry.test"
	knownB = "https://b.registry.test"
)

// knownState is what the reader has saved of an identity at a registry.
type knownState struct {
	at   string
	head *DidKeyEvidence
	key  string
}

func saveKnown(t *testing.T, pins *PinStore, id checkpointIdentity, states ...knownState) {
	t.Helper()
	heads := checkpointsOf(t, pins)
	for _, s := range states {
		if heads[s.at] == nil {
			heads[s.at] = map[string]*VerifiedLogHead{}
		}
		heads[s.at][id.stableID] = &VerifiedLogHead{Seq: s.head.Seq, EntryHash: s.head.EntryHash, CurrentDIDKey: s.key}
	}
	if err := pins.setRootField(receivedHeadsField, heads, len(heads)); err != nil {
		t.Fatal(err)
	}
}

// knownKeyReader reads both kinds of sender at the registry asked, which
// acme.com's record and the chain's domain name. It is the team's, or the team's
// is another one: then only a sender with an address is asked about there.
func knownKeyReader(t *testing.T, id checkpointIdentity, asked *httptest.Server, others map[string]*httptest.Server, teams bool, pins *PinStore) (url string, c *Client, read func(addressed bool, key, receivedAt string) VerificationStatus) {
	t.Helper()
	url = registryTestOrigin(t, "asked.registry.test", asked.URL)
	routes := map[string]string{"asked.registry.test": asked.URL}
	for at, other := range others {
		routes[strings.TrimPrefix(at, "https://")] = other.URL
	}
	teamURL := url
	if !teams {
		teamURL = "https://team.registry.test"
	}
	w := newSenderRegistryWorld(t, "awid=v1; controller=CONTROLLER; registry="+url+";")
	dns := senderRegistryTXT{"_awid.acme.com": "awid=v1; controller=" + id.oldDID + "; registry=" + url + ";"}
	for name, record := range w.chain.DeliveryTeamRegistry.DNSResolver.(senderRegistryTXT) {
		dns[name] = record
	}
	resolver := func(own, domain string) *RegistryResolver {
		r := NewRegistryResolver(registryRoutingHTTPClient(t, routes), dns)
		routeUntrustedResolverRegistriesToInjectedClient(r)
		r.setRegistryPolicy(own, domain)
		return r
	}
	var err error
	c, err = NewWithIdentity("http://example", seededKey(21), ComputeDIDKey(seededKey(21).Public().(ed25519.PublicKey)))
	if err != nil {
		t.Fatal(err)
	}
	c.SetPinStore(pins, "")
	c.SetResolver(&ChainResolver{Team: w.chain.Team, DeliveryTeamRegistry: resolver(teamURL, ""), Registry: resolver(teamURL, "team.example")})
	return url, c, func(addressed bool, key, receivedAt string) VerificationStatus {
		t.Helper()
		sender := w.sender
		member := *sender.Membership
		member.MemberDIDAW = id.stableID
		sender.DID, sender.StableID, sender.Membership, sender.ReceivedAt = key, id.stableID, &member, receivedAt
		if addressed {
			sender.Address = "acme.com/alice"
		}
		status, _ := c.NormalizeReceivedSender(context.Background(), Verified, sender)
		return status
	}
}

// knownHistory is a log of the identity that seed 11 made: each step a key by
// its seed, and when it came in.
type knownStep struct {
	seed byte
	at   string
}

func knownHistory(t *testing.T, steps ...knownStep) (string, []*DidKeyEvidence) {
	t.Helper()
	did := func(seed byte) string { return ComputeDIDKey(seededKey(seed).Public().(ed25519.PublicKey)) }
	stableID := ComputeStableID(seededKey(11).Public().(ed25519.PublicKey))
	var log []*DidKeyEvidence
	for i, step := range steps {
		head := &DidKeyEvidence{Seq: i + 1, Operation: "create", NewDIDKey: did(step.seed), AuthorizedBy: did(step.seed), Timestamp: step.at}
		signer := seededKey(step.seed)
		if i > 0 {
			previous, hash := did(steps[i-1].seed), log[i-1].EntryHash
			head.Operation, head.PreviousDIDKey, head.PrevEntryHash, head.AuthorizedBy = "rotate_key", &previous, &hash, previous
			signer = seededKey(steps[i-1].seed)
		}
		log = append(log, signedDidKeyResolution(t, signer, &DidKeyResolution{DIDAW: stableID, CurrentDIDKey: did(step.seed), LogHead: head}).LogHead)
	}
	return did(steps[len(steps)-1].seed), log
}

// K1 (seed 11) is the first key and K2 (12) the next one, from the 2nd on; K5
// (15) comes after K2. K3 and K4 (13, 14) are in another registry's history
// alone, with that registry's times.
func TestOnlyTheHomeOfAnIDSaysWhichKeyItHas(t *testing.T) {
	id := newCheckpointIdentity(t)
	k := func(seed byte) string { return ComputeDIDKey(seededKey(seed).Public().(ed25519.PublicKey)) }
	const day1, day2, day3, day5 = "2026-11-01T00:00:00Z", "2026-11-02T00:00:00Z", "2026-11-03T00:00:00Z", "2026-11-05T00:00:00Z"
	const before, after = "2026-11-01T12:00:00Z", "2026-11-04T00:00:00Z"
	days := []string{day1, day2, day3, day5}
	log := func(times []string, seeds []byte) (string, []*DidKeyEvidence) {
		steps := make([]knownStep, len(seeds))
		for i, seed := range seeds {
			steps[i] = knownStep{seed, times[i]}
		}
		return knownHistory(t, steps...)
	}
	serve := func(seeds ...byte) *httptest.Server {
		current, entries := log(days, seeds)
		return identityRegistry(t, id, current, entries...)
	}
	later := func(seeds ...byte) *httptest.Server { // Its last change is after the mail.
		times := append(append([]string{}, day1, day3, day5)[:len(seeds)-1], day5)
		current, entries := log(times, seeds)
		return identityRegistry(t, id, current, entries...)
	}
	without := func(server *httptest.Server, status int, suffix string) *httptest.Server {
		broken := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, suffix) {
				http.Error(w, "{}", status)
				return
			}
			server.Config.Handler.ServeHTTP(w, r)
		}))
		t.Cleanup(broken.Close)
		return broken
	}
	ahead := func() *httptest.Server {
		current, entries := log([]string{day1, day3, time.Now().AddDate(1, 0, 0).UTC().Format(time.RFC3339)}, []byte{11, 13, 12})
		return identityRegistry(t, id, current, entries...)
	}
	state := func(at string, seeds ...byte) knownState {
		key, entries := log(days, seeds)
		return knownState{at, entries[len(entries)-1], key}
	}
	const here = "asked"
	type at = map[string]*httptest.Server
	owners := at{knownA: serve(11, 12)}
	a1, a2 := []knownState{state(knownA, 11)}, []knownState{state(knownA, 11, 12)}
	announced := func(from, to byte) *RotationAnnouncement {
		now := time.Now().UTC().Format(time.RFC3339)
		signature, err := SignRotation(seededKey(from), k(from), k(to), now)
		if err != nil {
			t.Fatal(err)
		}
		return &RotationAnnouncement{OldDID: k(from), NewDID: k(to), Timestamp: now, OldKeySignature: signature}
	}
	type row struct {
		others     at // The registries that are known, by name; one that is not here is silent.
		asked      *httptest.Server
		saved      []knownState
		entry      byte // The key of a confirmed entry.
		signed     byte
		receivedAt string
		rotation   *RotationAnnouncement
		want       VerificationStatus
		atNew      VerificationStatus // For a new address, when it is another.
		home       string             // Where the state is afterwards, and for which key.
		key        byte
	}
	for rowName, c := range map[string]row{
		"nothing; A: K1":                            {asked: serve(11), signed: 11, want: Verified, home: here, key: 11},
		"nothing; A's history cannot be read":       {asked: without(serve(11, 12), 503, "/log"), signed: 12, want: VerificationStale},
		"nothing; A: K1, K2; an old mail":           {asked: serve(11, 12), signed: 11, receivedAt: before, want: Verified},
		"A: K1; A: K1, K2; K2":                      {asked: serve(11, 12), saved: []knownState{state(here, 11)}, signed: 12, want: Verified, home: here, key: 12},
		"A: K1; B: K1; K1":                          {others: at{knownA: serve(11)}, asked: serve(11), saved: a1, signed: 11, want: Verified, home: knownA, key: 11},
		"A: K2; B: K1; K1":                          {others: owners, asked: serve(11), saved: a2, signed: 11, receivedAt: after, want: IdentityMismatch, home: knownA, key: 12},
		"A: K2; T: K1, K3, K2; K3":                  {others: owners, asked: later(11, 13, 12), saved: a2, signed: 13, receivedAt: after, want: IdentityMismatch, home: knownA, key: 12},
		"A: K2; T: K1, K3, K4; K3":                  {others: owners, asked: later(11, 13, 14), saved: a2, signed: 13, receivedAt: after, want: IdentityMismatch, home: knownA, key: 12},
		"A: K2; T: K1, K3; K3":                      {others: owners, asked: serve(11, 13), saved: a2, signed: 13, receivedAt: after, want: IdentityMismatch, home: knownA, key: 12},
		"A: K1, shows K2; T: K1, K3; K3":            {others: owners, asked: serve(11, 13), saved: a1, signed: 13, receivedAt: after, want: IdentityMismatch, home: knownA, key: 12},
		"A: K1, shows K2; T: K1; K1":                {others: owners, asked: serve(11), saved: a1, signed: 11, receivedAt: after, want: IdentityMismatch, home: knownA, key: 12},
		"A: K1, shows K2; T: K1, K3; K2":            {others: owners, asked: serve(11, 13), saved: a1, signed: 12, want: Verified, home: knownA, key: 12},
		"A: K2; T: K1, K2 later; K1 after":          {others: owners, asked: later(11, 12), saved: a2, signed: 11, receivedAt: after, want: IdentityMismatch, home: knownA, key: 12},
		"A: K2; B: K1; K1 before":                   {others: owners, asked: serve(11), saved: a2, signed: 11, receivedAt: before, want: Verified, home: knownA, key: 12},
		"A: K1; B: K1, K2; K2":                      {others: at{knownA: serve(11)}, asked: serve(11, 12), saved: a1, signed: 12, want: IdentityMismatch, home: knownA, key: 11},
		"T: K3; A: K1, K2; K2":                      {others: at{knownB: serve(11, 13)}, asked: serve(11, 12), saved: []knownState{state(knownB, 11, 13)}, signed: 12, want: IdentityMismatch, home: knownB, key: 13},
		"A: K2, silent; K2":                         {asked: serve(11, 13), saved: a2, signed: 12, want: Verified, atNew: VerificationStale, home: knownA, key: 12},
		"A: K1, K3, K2 dated a year ahead; K3":      {asked: ahead(), saved: []knownState{state(here, 11, 13)}, signed: 13, receivedAt: after, want: VerificationStale, home: here, key: 13},
		"nothing; T: K1, K3 dated a year ahead; K3": {asked: ahead(), signed: 12, want: VerificationStale},
		"A: K2, silent; K1":                         {asked: serve(11), saved: a2, signed: 11, receivedAt: after, want: VerificationStale, home: knownA, key: 12},
		"A: K2, silent; K3":                         {asked: serve(11, 13), saved: a2, signed: 13, receivedAt: after, want: VerificationStale, home: knownA, key: 12},
		"A: K1, silent; T: K1; K1":                  {asked: serve(11), saved: a1, signed: 11, want: Verified, atNew: VerificationStale, home: knownA, key: 11},
		"A: K1, silent; K3 with K1's announcement":  {asked: serve(11, 13), saved: a1, entry: 11, signed: 13, rotation: announced(11, 13), want: VerificationStale, home: knownA, key: 11},
		"A: K2, has no such ID; K2":                 {others: at{knownA: without(serve(11, 12), 404, "/key")}, asked: serve(11, 12), saved: a2, signed: 12, want: VerificationStale, home: knownA, key: 12},
		"A: K1 and B: K2":                           {others: at{knownA: serve(11), knownB: serve(11, 12)}, asked: serve(11, 12), saved: []knownState{state(knownA, 11), state(knownB, 11, 12)}, signed: 12, want: VerificationStale, home: knownB, key: 12},
		"a state that cannot be read":               {others: owners, asked: serve(11, 12), saved: []knownState{{knownA, id.rotate, ""}}, signed: 12, want: VerificationStale},
		"entry K2; B: K1; K1":                       {asked: serve(11), entry: 12, signed: 11, want: VerificationStale},
		"entry K2; T: K1, K3, K2; K3":               {asked: later(11, 13, 12), entry: 12, signed: 13, receivedAt: after, want: VerificationStale},
		"entry K2; T: K1, K3; K3":                   {asked: serve(11, 13), entry: 12, signed: 13, receivedAt: after, want: VerificationStale},
		"entry K2; A: K1, K2, K5; K5":               {asked: serve(11, 12, 15), entry: 12, signed: 15, want: Verified, home: here, key: 15},
		"entry K2; A: K1, K2; K2":                   {asked: serve(11, 12), entry: 12, signed: 12, want: Verified, home: here, key: 12},
		"entry K2; the history cannot be read; K2":  {asked: without(serve(11, 12), 503, "/log"), entry: 12, signed: 12, want: VerificationStale},
		"entry K1; the history cannot be read; K2":  {asked: without(serve(11, 12), 503, "/log"), entry: 11, signed: 12, want: VerificationStale},
	} {
		for _, sender := range []string{"a known address", "a new address", "no address"} {
			if sender == "no address" && c.rotation != nil {
				continue
			}
			want, home := c.want, c.home
			if sender == "a new address" && c.atNew != "" {
				want = c.atNew
			}
			if sender != "a known address" && c.entry != 0 && len(c.saved) == 0 {
				want, home = VerificationStale, "" // An entry without a state waits for its own address.
			}
			pins := NewPinStore()
			if entry := c.entry; entry != 0 || sender == "a known address" && len(c.saved) == 1 && c.saved[0].key != "" {
				key := k(entry)
				if entry == 0 {
					key = c.saved[0].key
				}
				pinFor(pins, id, key)
				if sender != "a known address" {
					pins.Pins[id.stableID].Address = "acme.com/other"
					pins.Addresses = map[string]string{"acme.com/other": id.stableID}
				}
			}
			url, client, read := knownKeyReader(t, id, c.asked, c.others, true, pins)
			name := func(at string) string {
				if at == here {
					return url
				}
				return at
			}
			var states []knownState
			for _, s := range c.saved {
				states = append(states, knownState{name(s.at), s.head, s.key})
			}
			saveKnown(t, pins, id, states...)
			keep := func() string {
				if want == Verified { // It may bring a new address.
					return mustJSON(t, checkpointsOf(t, pins))
				}
				return mustJSON(t, checkpointsOf(t, pins)) + mustJSON(t, pins.Addresses) + pinKeys(pins)
			}
			was := keep()
			for mail := 1; mail <= 3; mail++ {
				got := VerificationStatus("")
				if c.rotation != nil {
					got, _ = client.NormalizeSenderTrust(context.Background(), Verified, "acme.com/alice", k(c.signed), id.stableID, c.rotation, nil, nil)
				} else {
					got = read(sender != "no address", k(c.signed), c.receivedAt)
				}
				if got != want {
					t.Errorf("%s, %s, mail %d: %s, want %s", rowName, sender, mail, got, want)
				}
			}
			moves := (len(c.saved) == 0 || c.saved[0].key != k(c.key)) && home != ""
			if now := keep(); moves && want != Verified {
				if pin := pins.Pins[id.stableID]; pin != nil && pin.DIDKey != c.saved[0].key {
					t.Errorf("%s, %s: a refused mail moved the entry to %s", rowName, sender, pin.DIDKey)
				}
			} else if !moves && now != was {
				t.Errorf("%s, %s: something was written: %s; it was %s", rowName, sender, now, was)
			}
			if home != "" {
				if saved := checkpointsOf(t, pins)[name(home)][id.stableID]; saved == nil || saved.CurrentDIDKey != k(c.key) || len(checkpointsOf(t, pins)) != max(1, len(c.saved)) {
					t.Errorf("%s, %s: the states: %s", rowName, sender, mustJSON(t, checkpointsOf(t, pins)))
				}
			}
		}
	}
}

func pinKeys(pins *PinStore) string {
	keys := make([]string, 0, len(pins.Pins))
	for id, pin := range pins.Pins {
		keys = append(keys, id+"="+pin.DIDKey)
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

// A mail that does not itself come out verified makes no home and enters nothing,
// whatever else refuses it.
func TestAMailThatIsNotVerifiedWritesNothing(t *testing.T) {
	id := newCheckpointIdentity(t)
	whole := identityRegistry(t, id, id.newDID, id.create, id.rotate)
	silentRegistry := httptest.NewTLSServer(http.NotFoundHandler())
	silentRegistry.Close()
	other := "did:aw:other"
	for name, c := range map[string]struct {
		asked, home *httptest.Server
		prepare     func(*PinStore)
		status      VerificationStatus
		signed      string
		want        VerificationStatus
	}{
		"the address is another's, no home": {whole, nil, func(pins *PinStore) {
			pins.StorePin(other, "acme.com/alice", "", "")
			pins.Pins[other].StableID, pins.Pins[other].DIDKey = other, id.oldDID
		}, Verified, id.newDID, IdentityMismatch},
		"the address is another's, with a home": {whole, whole, func(pins *PinStore) {
			pins.StorePin(other, "acme.com/alice", "", "")
			pins.Pins[other].StableID, pins.Pins[other].DIDKey = other, id.oldDID
			saveKnown(t, pins, id, knownState{knownA, id.rotate, id.newDID})
		}, Verified, id.newDID, IdentityMismatch},
		"the mail is for somebody else": {whole, nil, func(*PinStore) {}, IdentityMismatch, id.newDID, IdentityMismatch},
		"a known sender claims an address whose registry is silent": {silentRegistry, whole, func(pins *PinStore) {
			saveKnown(t, pins, id, knownState{knownA, id.rotate, id.newDID})
		}, Verified, id.newDID, VerificationStale},
	} {
		pins := NewPinStore()
		c.prepare(pins)
		others := map[string]*httptest.Server{}
		if c.home != nil {
			others[knownA] = c.home
		}
		_, client, _ := knownKeyReader(t, id, c.asked, others, true, pins)
		keep := func() string {
			return mustJSON(t, checkpointsOf(t, pins)) + mustJSON(t, pins.Addresses) + pinKeys(pins)
		}
		was := keep()
		if got, _ := client.NormalizeSenderTrust(context.Background(), c.status, "acme.com/alice", c.signed, id.stableID, nil, nil, nil); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
		if now := keep(); now != was {
			t.Errorf("%s: something was written: %s; it was %s", name, now, was)
		}
	}
}

// A fork's mark counts at the home, and a mark at another registry says nothing.
func TestAMarkCountsAtTheHome(t *testing.T) {
	id := newCheckpointIdentity(t)
	for marked, want := range map[string]VerificationStatus{knownA: IdentityMismatch, knownB: Verified} {
		for _, readable := range []bool{true, false} {
			pins := NewPinStore()
			pinFor(pins, id, id.newDID)
			saveKnown(t, pins, id, knownState{knownA, id.rotate, id.newDID})
			forks := map[string]map[string]int{}
			markFork(forks, marked, id.stableID, 2)
			if err := pins.setRootField(forkedIdentitiesField, forks, len(forks)); err != nil {
				t.Fatal(err)
			}
			others := map[string]*httptest.Server{}
			if readable {
				others[knownA] = identityRegistry(t, id, id.newDID, id.create, id.rotate)
			}
			_, _, read := knownKeyReader(t, id, identityRegistry(t, id, id.newDID, id.create, id.rotate), others, true, pins)
			for _, addressed := range []bool{true, false} {
				if got := read(addressed, id.newDID, ""); got != want {
					t.Errorf("a mark at %s, the home readable %v, with an address %v: %s, want %s", marked, readable, addressed, got, want)
				}
			}
		}
	}
}

// What another check accepts meanwhile is not passed over: neither the state nor
// the entry is written.
func TestNothingIsWrittenPastAHomeMadeMeanwhile(t *testing.T) {
	id := newCheckpointIdentity(t)
	for name, meanwhile := range map[string]func(*PinStore){
		"a home elsewhere": func(pins *PinStore) { saveKnown(t, pins, id, knownState{knownB, id.rotate, id.newDID}) },
		"an entry with another key": func(pins *PinStore) {
			pinFor(pins, id, id.newDID)
			pins.Pins[id.stableID].Address, pins.Addresses = "acme.com/other", map[string]string{"acme.com/other": id.stableID}
		},
	} {
		pins := NewPinStore()
		c := &Client{resolver: &ChainResolver{Registry: NewRegistryResolver(nil, staticTXTResolver{})}}
		c.SetPinStore(pins, "")
		write := identityCheckpointWrite{RegistryURL: knownA, StableID: id.stableID, Head: &VerifiedLogHead{Seq: 1, EntryHash: id.create.EntryHash, CurrentDIDKey: id.oldDID}}
		evidence := registryEvidence{status: Verified, currentKeyConfirmed: true, judged: true, addressIs: true, answer: senderKeyAnswer{status: Verified, present: true, state: &write}}
		meanwhile(pins)
		was := mustJSON(t, checkpointsOf(t, pins)) + pinKeys(pins)
		meta := &agentMeta{Resolved: true, Authoritative: true, DID: id.oldDID, StableID: id.stableID, IdentityScope: IdentityModeGlobal, Custody: CustodySelf}
		got := c.checkResolvedSenderPin(context.Background(), resolvedSenderPinCheck{Status: Verified, RawAddress: "acme.com/alice", TrustAddress: "acme.com/alice", FromDID: id.oldDID, FromStableID: id.stableID, Metadata: meta, Registry: evidence})
		if now := mustJSON(t, checkpointsOf(t, pins)) + pinKeys(pins); got != VerificationStale || now != was {
			t.Errorf("%s: %s; %s, it was %s", name, got, now, was)
		}
		if err := c.saveIdentityCheckpoint(write); err == nil || checkpointsOf(t, pins)[knownA] != nil {
			t.Errorf("%s: a state alone was saved", name)
		}
	}
}

// Nothing is sent to a key on which the home and the address's registry do not
// agree, sealed or bound, by mail or chat, and a send writes nothing.
func TestASendNeedsTheHomeAndTheAddressToSayOneKey(t *testing.T) {
	id := newCheckpointIdentity(t)
	start, whole := identityRegistry(t, id, id.oldDID, id.create), identityRegistry(t, id, id.newDID, id.create, id.rotate)
	noLog := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/log") {
			http.Error(w, "{}", http.StatusNotFound)
			return
		}
		whole.Config.Handler.ServeHTTP(w, r)
	}))
	defer noLog.Close()
	for name, c := range map[string]struct {
		asked, home *httptest.Server
		state       *knownState
		entry       string
		to, code    string
		words       []string
	}{
		"no home":                                   {asked: whole, to: id.newDID},
		"both say the key":                          {asked: whole, home: whole, state: &knownState{knownA, id.rotate, id.newDID}, to: id.newDID},
		"both say a new key":                        {asked: whole, home: whole, state: &knownState{knownA, id.create, id.oldDID}, to: id.newDID},
		"the address's registry has the old key":    {asked: start, home: whole, state: &knownState{knownA, id.rotate, id.newDID}, code: ErrorCodeRecipientIdentityMismatch, words: []string{knownA, "https://asked.registry.test", "say different keys"}},
		"the home has the old key":                  {asked: whole, home: start, state: &knownState{knownA, id.create, id.oldDID}, code: ErrorCodeRecipientIdentityMismatch, words: []string{knownA, "https://asked.registry.test"}},
		"the home is silent":                        {asked: whole, state: &knownState{knownA, id.rotate, id.newDID}, code: ErrorCodeRecipientRegistryUnavailable},
		"a state that cannot be read":               {asked: whole, home: whole, state: &knownState{knownA, id.rotate, ""}, code: ErrorCodeRecipientRegistryUnavailable},
		"an entry whose key the registry has":       {asked: whole, entry: id.oldDID, to: id.newDID},
		"an entry whose key the registry has never": {asked: start, entry: id.newDID, code: ErrorCodeRecipientRegistryUnavailable},
		"no home, and a key without its history":    {asked: noLog, code: ErrorCodeRecipientRegistryUnavailable},
	} {
		pins := NewPinStore()
		others := map[string]*httptest.Server{}
		if c.home != nil {
			others[knownA] = c.home
		}
		if c.entry != "" {
			pinFor(pins, id, c.entry)
		}
		_, client, _ := knownKeyReader(t, id, c.asked, others, true, pins)
		if c.state != nil {
			saveKnown(t, pins, id, *c.state)
		}
		was := mustJSON(t, checkpointsOf(t, pins)) + pinKeys(pins)
		check := func(what, to string, err error) {
			t.Helper()
			if to != c.to || (err == nil) != (c.code == "") || err != nil && DescribeError(err).Code != c.code {
				t.Errorf("%s, %s: to %q, %v; want %q, %q", name, what, to, err, c.to, c.code)
			}
			for _, word := range append(c.words, "Nothing was sent") {
				if err != nil && !strings.Contains(err.Error(), word) {
					t.Errorf("%s, %s: %v, without %q", name, what, err, word)
				}
			}
		}
		sealed, err := client.resolveSealedRecipient(context.Background(), "mail", "acme.com/alice")
		to := ""
		if sealed != nil {
			to = sealed.DID
		}
		check("sealed", to, err)
		for _, kind := range []string{"mail", "chat"} {
			env := &MessageEnvelope{Type: kind, To: "acme.com/alice", Body: "hello", RequireRecipientBinding: true}
			_, err := client.signEnvelope(context.Background(), env)
			if to = env.ToDID; err != nil {
				to = ""
			}
			check("plain "+kind, to, err)
		}
		if now := mustJSON(t, checkpointsOf(t, pins)) + pinKeys(pins); now != was && name != "both say a new key" {
			t.Errorf("%s: a send wrote something: %s; it was %s", name, now, was)
		}
	}
}

// With one registry nothing is asked more often: the address once, the key once,
// and the whole log only at first contact.
func TestOneRegistryIsAskedNothingTwice(t *testing.T) {
	id := newCheckpointIdentity(t)
	served := identityRegistry(t, id, id.newDID, id.create, id.rotate)
	asked := map[string]int{}
	counted := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked[r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]]++
		served.Config.Handler.ServeHTTP(w, r)
	}))
	defer counted.Close()
	pins := NewPinStore()
	for _, want := range []map[string]int{{"alice": 1, "key": 1, "log": 1}, {"alice": 1, "key": 1}} {
		clear(asked)
		_, _, read := knownKeyReader(t, id, counted, nil, true, pins) // A new client each time.
		for range 3 {
			if got := read(true, id.newDID, ""); got != Verified {
				t.Fatal(got)
			}
		}
		if mustJSON(t, asked) != mustJSON(t, want) {
			t.Errorf("asked %v, want %v", asked, want)
		}
	}
}

// A key counts only with a history that is read and verifies.
func TestAKeyWithoutItsHistoryIsNobodys(t *testing.T) {
	id := newCheckpointIdentity(t)
	anotherKey := ComputeDIDKey(seededKey(31).Public().(ed25519.PublicKey))
	for _, noLog := range []int{http.StatusServiceUnavailable, http.StatusNotFound, http.StatusOK} {
		another := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.Contains(r.URL.Path, "/addresses/"):
				_ = json.NewEncoder(w).Encode(map[string]any{"address_id": "x", "domain": "acme.com", "name": "alice", "did_aw": id.stableID, "current_did_key": anotherKey, "created_at": "2026-11-01T00:00:00Z"})
			case strings.HasSuffix(r.URL.Path, "/key"):
				_ = json.NewEncoder(w).Encode(map[string]any{"did_aw": id.stableID, "current_did_key": anotherKey, "id_tree": map[string]any{"enrolled": false}})
			case noLog == http.StatusOK:
				_ = json.NewEncoder(w).Encode([]any{})
			default:
				http.Error(w, "{}", noLog)
			}
		}))
		defer another.Close()
		for reader, prepare := range map[string]func(*PinStore){
			"a reader with nothing": func(*PinStore) {},
			"a reader who knows the owner": func(pins *PinStore) {
				pinFor(pins, id, id.newDID)
				saveKnown(t, pins, id, knownState{knownA, id.rotate, id.newDID})
			},
			"a reader with an entry alone": func(pins *PinStore) { pinFor(pins, id, id.newDID) },
		} {
			for _, homeReadable := range []bool{true, false} {
				pins := NewPinStore()
				prepare(pins)
				others := map[string]*httptest.Server{}
				if homeReadable {
					others[knownA] = identityRegistry(t, id, id.newDID, id.create, id.rotate)
				}
				_, _, read := knownKeyReader(t, id, another, others, true, pins)
				keep := func() string {
					return mustJSON(t, checkpointsOf(t, pins)) + mustJSON(t, pins.Addresses) + pinKeys(pins)
				}
				was := keep()
				for range 2 {
					for _, addressed := range []bool{true, false} {
						if got := read(addressed, anotherKey, ""); got.Trusted() {
							t.Errorf("no history (%d), %s, the home readable %v, with an address %v: %s", noLog, reader, homeReadable, addressed, got)
						}
					}
				}
				if now := keep(); now != was {
					t.Errorf("no history (%d), %s: something was written: %s; it was %s", noLog, reader, now, was)
				}
			}
		}
	}
}

// Two writers that meet an identity at the same moment at two registries leave
// one home: the store's merge, on the newest file, refuses the second.
func TestAMergeKeepsOneHome(t *testing.T) {
	id := newCheckpointIdentity(t)
	with := func(states ...knownState) *PinStore {
		pins := NewPinStore()
		saveKnown(t, pins, id, states...)
		return pins
	}
	a, b := knownState{knownA, id.rotate, id.newDID}, knownState{knownB, id.create, id.oldDID}
	var conflict *PinStoreConflictError
	if merged, err := MergePinStoreChanges(NewPinStore(), with(b), with(a)); !errors.As(err, &conflict) {
		t.Fatalf("a second home was merged: %v, %v", merged, err)
	}
	if merged, err := MergePinStoreChanges(NewPinStore(), with(a), with(a)); err != nil || len(checkpointsOf(t, merged)) != 1 {
		t.Fatalf("the same home twice: %v", err)
	}
	if merged, err := MergePinStoreChanges(with(knownState{knownA, id.create, id.oldDID}), with(a), with(knownState{knownA, id.create, id.oldDID})); err != nil || checkpointsOf(t, merged)[knownA][id.stableID].Seq != 2 {
		t.Fatalf("a home that moves on: %v", err)
	}
}

// A home that answers a refused mail is believed all the same: what it says is
// saved, so that the next outage does not vouch for the key that it replaced. In
// an outage the service's member row may say more.
func TestAnOutageGoesByWhatTheHomeSaidLast(t *testing.T) {
	id := newCheckpointIdentity(t)
	const after = "2026-11-04T00:00:00Z"
	for _, addressed := range []bool{true, false} {
		pins := NewPinStore()
		pinFor(pins, id, id.oldDID)
		saveKnown(t, pins, id, knownState{knownA, id.create, id.oldDID})
		start := identityRegistry(t, id, id.oldDID, id.create)
		home := map[string]*httptest.Server{knownA: identityRegistry(t, id, id.newDID, id.create, id.rotate)}
		if _, _, read := knownKeyReader(t, id, start, home, true, pins); read(addressed, id.oldDID, after) != IdentityMismatch {
			t.Fatal("the replaced key, while the home answers")
		}
		if saved := checkpointsOf(t, pins)[knownA][id.stableID]; saved.CurrentDIDKey != id.newDID || pins.Pins[id.stableID].DIDKey != id.oldDID {
			t.Fatalf("the state has %s, the entry %s", saved.CurrentDIDKey, pins.Pins[id.stableID].DIDKey)
		}
		_, _, read := knownKeyReader(t, id, start, nil, true, pins)
		if got := read(addressed, id.oldDID, after); got != VerificationStale {
			t.Errorf("then the home is silent, the replaced key, with an address %v: %s", addressed, got)
		}
		if got := read(addressed, id.newDID, after); got != Verified {
			t.Errorf("and the present key, with an address %v: %s", addressed, got)
		}
	}
	// Without an address, a member row that names another key.
	pins := NewPinStore()
	saveKnown(t, pins, id, knownState{knownA, id.create, id.oldDID})
	w := newSenderRegistryWorld(t, "")
	resolver := NewRegistryResolver(registryRoutingHTTPClient(t, nil), staticTXTResolver{})
	routeUntrustedResolverRegistriesToInjectedClient(resolver)
	w.client.SetPinStore(pins, "")
	w.client.SetResolver(&ChainResolver{Team: w.chain.Team, DeliveryTeamRegistry: resolver, Registry: resolver})
	for rowKey, want := range map[string]VerificationStatus{"": Verified, id.oldDID: Verified, id.newDID: VerificationStale} {
		w.sender.DID, w.sender.StableID = id.oldDID, id.stableID
		w.sender.Membership.MemberDIDAW, w.sender.Membership.MemberDIDKey = id.stableID, rowKey
		if got := w.normalize(t); got != want {
			t.Errorf("the home is silent, the member row names %q: %s, want %s", rowKey, got, want)
		}
	}
}

// The registry of the claimed address and the home are two questions, and the
// silence of one never answers for the other.
func TestAnAddressThatCannotBeReadDoesNotSilenceTheHome(t *testing.T) {
	id := newCheckpointIdentity(t)
	anotherKey := ComputeDIDKey(seededKey(13).Public().(ed25519.PublicKey))
	silent := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "{}", http.StatusServiceUnavailable) }))
	defer silent.Close()
	home := map[string]*httptest.Server{knownA: identityRegistry(t, id, id.newDID, id.create, id.rotate)}
	for _, c := range []struct {
		held bool // The reader's entry is at the address that the mail claims.
		key  string
		want VerificationStatus
	}{
		{true, id.oldDID, IdentityMismatch}, {true, anotherKey, IdentityMismatch}, {true, id.newDID, Verified},
		{false, id.oldDID, IdentityMismatch}, {false, anotherKey, IdentityMismatch}, {false, id.newDID, VerificationStale},
	} {
		pins := NewPinStore()
		pinFor(pins, id, id.oldDID)
		if !c.held {
			pins.Pins[id.stableID].Address, pins.Addresses = "acme.com/other", map[string]string{"acme.com/other": id.stableID}
		}
		saveKnown(t, pins, id, knownState{knownA, id.create, id.oldDID})
		_, _, read := knownKeyReader(t, id, silent, home, true, pins)
		if got := read(true, c.key, "2026-11-04T00:00:00Z"); got != c.want {
			t.Errorf("held %v, %s: %s, want %s", c.held, c.key, got, c.want)
		}
		if saved := checkpointsOf(t, pins)[knownA][id.stableID]; saved.CurrentDIDKey != id.newDID {
			t.Errorf("held %v, %s: the home's answer was not saved", c.held, c.key)
		}
		entry := id.oldDID
		if c.want == Verified {
			entry = id.newDID
		}
		if _, entered := pins.Addresses["acme.com/alice"]; pins.Pins[id.stableID].DIDKey != entry || entered != c.held {
			t.Errorf("held %v, %s: the entries are %v, %s", c.held, c.key, pins.Addresses, pinKeys(pins))
		}
	}
}

// An address that goes to another ID is that ID's when the controller of its
// domain signs so, and names the ID that it replaces. The new ID gets a home of
// its own.
func TestAnAddressGoesToAnotherIDByItsControllersWord(t *testing.T) {
	const address = "acme.com/alice"
	next, controller := seededKey(41), seededKey(42)
	did, old := ComputeDIDKey(next.Public().(ed25519.PublicKey)), newCheckpointIdentity(t)
	controllerDID := ComputeDIDKey(controller.Public().(ed25519.PublicKey))
	signed := func(key ed25519.PrivateKey, oldDID string) *ReplacementAnnouncement {
		now := time.Now().UTC().Format(time.RFC3339)
		payload := CanonicalReplacementJSON(address, controllerDID, oldDID, did, now)
		return &ReplacementAnnouncement{Address: address, OldDID: oldDID, NewDID: did, ControllerDID: controllerDID, Timestamp: now,
			ControllerSignature: base64.RawStdEncoding.EncodeToString(ed25519.Sign(key, []byte(payload)))}
	}
	for name, c := range map[string]struct {
		announced *ReplacementAnnouncement
		want      VerificationStatus
	}{
		"signed by the controller, for the old ID": {signed(controller, old.stableID), Verified},
		"none":                            {nil, IdentityMismatch},
		"signed by somebody else":         {signed(next, old.stableID), IdentityMismatch},
		"for another ID than the old one": {signed(controller, "did:aw:another"), IdentityMismatch},
	} {
		registry, stableID := registryWithHistory(t, address, next)
		cached := registry.registryCache["acme.com"]
		cached.value.ControllerDID = controllerDID
		registry.registryCache["acme.com"] = cached
		pins := NewPinStore()
		pinFor(pins, old, old.newDID)
		saveKnown(t, pins, old, knownState{knownA, old.rotate, old.newDID})
		client, err := New("http://example")
		if err != nil {
			t.Fatal(err)
		}
		client.SetPinStore(pins, "")
		client.SetResolver(&ChainResolver{Registry: registry})
		for range 2 {
			if got, _ := client.NormalizeSenderTrust(context.Background(), Verified, address, did, stableID, nil, c.announced, nil); got != c.want {
				t.Errorf("%s: %s, want %s", name, got, c.want)
			}
		}
		holder, homes := old.stableID, 0
		if c.want == Verified {
			holder, homes = stableID, 1
		}
		made := 0
		for _, ids := range checkpointsOf(t, pins) {
			if ids[stableID] != nil {
				made++
			}
		}
		if pins.Addresses[address] != holder || made != homes || checkpointsOf(t, pins)[knownA][old.stableID] == nil {
			t.Errorf("%s: the address is %s's, %d homes of the new ID", name, pins.Addresses[address], made)
		}
	}
}

// An address whose last answer was another ID, and which cannot be read again,
// waits, and does not keep the home from being asked either.
func TestAnAddressLastSaidToBeAnothersDoesNotSilenceTheHome(t *testing.T) {
	id := newCheckpointIdentity(t)
	home := identityRegistry(t, id, id.newDID, id.create, id.rotate)
	for key, want := range map[string]VerificationStatus{id.newDID: VerificationStale, id.oldDID: IdentityMismatch} {
		pins := NewPinStore()
		pinFor(pins, id, id.oldDID)
		saveKnown(t, pins, id, knownState{knownA, id.create, id.oldDID})
		silent := httptest.NewTLSServer(http.NotFoundHandler())
		silent.Close()
		_, client, read := knownKeyReader(t, id, silent, map[string]*httptest.Server{knownA: home}, true, pins)
		registry := client.addressRegistry()
		registry.storeAddressCache("acme.com/alice", &registryAddressCacheValue{authority: DomainAuthority{RegistryURL: "https://asked.registry.test"},
			response: &registryAddressResponse{Domain: "acme.com", Name: "alice", DIDAW: "did:aw:another"}}, time.Hour)
		if got := read(true, key, "2026-11-04T00:00:00Z"); got != want {
			t.Errorf("%s: %s, want %s", key, got, want)
		}
		if saved := checkpointsOf(t, pins)[knownA][id.stableID]; saved.CurrentDIDKey != id.newDID || pins.Pins[id.stableID].DIDKey != id.oldDID {
			t.Errorf("%s: the state has %s, the entry %s", key, saved.CurrentDIDKey, pins.Pins[id.stableID].DIDKey)
		}
		// With no home there is nobody to ask, and the mail waits.
		if err := pins.setRootField(receivedHeadsField, nil, 0); err != nil {
			t.Fatal(err)
		}
		if got := read(true, key, "2026-11-04T00:00:00Z"); got != VerificationStale {
			t.Errorf("%s, no home: %s", key, got)
		}
	}
}

// A write that fails puts back everything that it touched: what memory holds is
// what the file has, and the next save of anything is a store that reads.
func TestAFailedWriteLeavesTheStoreAsItWas(t *testing.T) {
	const address = "acme.com/alice"
	next, controller := seededKey(41), seededKey(42)
	did, old := ComputeDIDKey(next.Public().(ed25519.PublicKey)), newCheckpointIdentity(t)
	controllerDID := ComputeDIDKey(controller.Public().(ed25519.PublicKey))
	registry, stableID := registryWithHistory(t, address, next)
	cached := registry.registryCache["acme.com"]
	cached.value.ControllerDID = controllerDID
	registry.registryCache["acme.com"] = cached
	now := time.Now().UTC().Format(time.RFC3339)
	moved := &ReplacementAnnouncement{Address: address, OldDID: old.stableID, NewDID: did, ControllerDID: controllerDID, Timestamp: now,
		ControllerSignature: base64.RawStdEncoding.EncodeToString(ed25519.Sign(controller, []byte(CanonicalReplacementJSON(address, controllerDID, old.stableID, did, now))))}
	for name, c := range map[string]struct {
		before    func(*PinStore)
		announced *ReplacementAnnouncement
	}{
		"an address that goes to another ID": {func(pins *PinStore) {
			pinFor(pins, old, old.newDID)
			saveKnown(t, pins, old, knownState{knownA, old.rotate, old.newDID})
		}, moved},
		"an entry under the key that becomes the ID's": {func(pins *PinStore) {
			pins.StorePin(did, address, "", "")
			pins.Pins[did].DIDKey = did
		}, nil},
		"an ID's entry that takes a second address": {func(pins *PinStore) {
			pins.StorePin(stableID, "acme.com/other", "", "")
			pins.Pins[stableID].StableID, pins.Pins[stableID].DIDKey = stableID, did
		}, nil},
	} {
		pins := NewPinStore()
		c.before(pins)
		client, err := New("http://example")
		if err != nil {
			t.Fatal(err)
		}
		client.SetPinStore(pins, filepath.Join(t.TempDir(), "known_agents.yaml"))
		full := true
		client.SetPinStorePersister(func(string, []byte, []byte) error {
			if full {
				return errors.New("no space left on device")
			}
			return nil
		})
		client.SetResolver(&ChainResolver{Registry: registry})
		was, err := pins.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := client.NormalizeSenderTrust(context.Background(), Verified, address, did, stableID, nil, c.announced, nil); got != VerificationStale {
			t.Errorf("%s: %s while nothing can be saved", name, got)
		}
		now, err := pins.Encode()
		if err != nil || string(now) != string(was) {
			t.Errorf("%s: %v; memory holds\n%s\nand the file\n%s", name, err, now, was)
		}
		if _, err := ParsePinStore(now); err != nil {
			t.Errorf("%s: the next save cannot be read: %v", name, err)
		}
		full = false
		if got, _ := client.NormalizeSenderTrust(context.Background(), Verified, address, did, stableID, nil, c.announced, nil); got != Verified || pins.Addresses[address] != stableID {
			t.Errorf("%s: %s once it can be saved again", name, got)
		}
	}
}

// The mail of a sender without an address stays verified while their home is
// silent, and one under a key that this reader does not know waits. Nothing is
// encrypted to the key that either carries until the home answers: that can be
// tried again, and nobody is told that the key was replaced. After a change that
// the home shows, the refusal is final.
func TestNoKeyIsTakenFromAMessageWhileTheHomeIsSilent(t *testing.T) {
	id := newCheckpointIdentity(t)
	w := newSenderRegistryWorld(t, "")
	for name, c := range map[string]struct {
		home            *httptest.Server
		signedBy        string
		status, checked VerificationStatus
		code            string
	}{
		"the home answers":                       {identityRegistry(t, id, id.oldDID, id.create), id.oldDID, Verified, Verified, "error"},
		"it is silent":                           {nil, id.oldDID, Verified, VerificationStale, "sender_check_unavailable"},
		"it is silent, and the key is not known": {nil, id.newDID, VerificationStale, VerificationStale, "sender_check_unavailable"},
		"the home shows a later key":             {identityRegistry(t, id, id.newDID, id.create, id.rotate), id.oldDID, Verified, Failed, "sender_not_confirmed"},
	} {
		pins := NewPinStore()
		saveKnown(t, pins, id, knownState{knownA, id.create, id.oldDID})
		routes := map[string]string{}
		if c.home != nil {
			routes["a.registry.test"] = c.home.URL
		}
		resolver := NewRegistryResolver(registryRoutingHTTPClient(t, routes), staticTXTResolver{})
		routeUntrustedResolverRegistriesToInjectedClient(resolver)
		w.client.SetPinStore(pins, "")
		w.client.SetResolver(&ChainResolver{Team: w.chain.Team, DeliveryTeamRegistry: resolver, Registry: resolver})
		row := &receivedMessage{fromAlias: "bob", fromDID: c.signedBy, fromStableID: id.stableID, receivedAt: id.create.Timestamp,
			senderMembership: &SenderMembership{TeamID: "crew:team.example", State: "active", MemberDIDAW: id.stableID}}
		status := w.client.receivedSenderStatus(context.Background(), row, Verified, ReceivedSenderBinding{})
		checked := row.checkedAs(status)
		_, err := replyKey(status, checked, &E2EEMessageEnvelope{From: E2EEIdentityRef{DID: c.signedBy, StableID: id.stableID}})
		if code := DescribeError(err).Code; status != c.status || checked != c.checked || code != c.code {
			t.Errorf("%s: %s, for a reply %s, %s; want %s, %s, %s", name, status, checked, code, c.status, c.checked, c.code)
		}
		if replaced := strings.Contains(err.Error(), "has a new key"); replaced != (c.code == "sender_not_confirmed") {
			t.Errorf("%s: a reply says %v", name, err)
		}
	}
}

// Encryption to a participant with a permanent ID and no address goes by the
// home as well: what the service's row or the team's registry names is not the
// key, and another one than the home's stops it.
func TestWhoHasNoAddressIsEncryptedToByTheHome(t *testing.T) {
	id := newCheckpointIdentity(t)
	third := ComputeDIDKey(seededKey(13).Public().(ed25519.PublicKey))
	encryptionKey := func(seed byte) *EncryptionKeyAssertion {
		key := seededKey(seed)
		assertion, err := BuildEncryptionKeyAssertion(key, ComputeDIDKey(key.Public().(ed25519.PublicKey)), id.stableID, bytes.Repeat([]byte{seed}, 32), "", time.Now().Add(-time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return assertion
	}
	withKey := func(registry *httptest.Server, seed byte) *httptest.Server {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			recorded := httptest.NewRecorder()
			registry.Config.Handler.ServeHTTP(recorded, r)
			body := map[string]any{}
			if !strings.HasSuffix(r.URL.Path, "/key") || json.Unmarshal(recorded.Body.Bytes(), &body) != nil {
				w.WriteHeader(recorded.Code)
				_, _ = w.Write(recorded.Body.Bytes())
				return
			}
			body["encryption_key"] = encryptionKey(seed)
			_ = json.NewEncoder(w).Encode(body)
		}))
		t.Cleanup(server.Close)
		return server
	}
	home := withKey(identityRegistry(t, id, id.newDID, id.create, id.rotate), 12)
	_, otherLog := knownHistory(t, knownStep{11, "2026-11-01T00:00:00Z"}, knownStep{13, "2026-11-03T00:00:00Z"})
	other := identityRegistry(t, id, third, otherLog...)
	noLog := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/log") {
			http.Error(w, "{}", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"did_aw": id.stableID, "current_did_key": third, "id_tree": map[string]any{"enrolled": false}})
	}))
	defer noLog.Close()
	unknown := httptest.NewTLSServer(http.NotFoundHandler())
	defer unknown.Close()
	for name, c := range map[string]struct {
		saved, up bool
		team      *httptest.Server
		rowSeed   byte // The key that the service's row names; 0: none.
		to, code  string
	}{
		"the team's registry and the row name another key": {true, true, other, 13, "", ErrorCodeRecipientIdentityMismatch},
		"the row alone names another key":                  {true, true, unknown, 13, "", ErrorCodeRecipientIdentityMismatch},
		"the team's registry alone names another key":      {true, true, other, 12, "", ErrorCodeRecipientIdentityMismatch},
		"another key, and no history":                      {true, true, noLog, 13, "", ErrorCodeRecipientIdentityMismatch},
		"the home is silent":                               {true, false, other, 12, "", ErrorCodeRecipientRegistryUnavailable},
		"no home, a key and no history":                    {false, true, noLog, 13, "", ErrorCodeRecipientRegistryUnavailable},
		"no home, the team's registry has the history":     {false, true, home, 12, id.newDID, ""},
		"the team's registry does not know the ID":         {true, true, unknown, 12, id.newDID, ""},
		"nor does the row name a key":                      {true, true, unknown, 0, id.newDID, ""},
		"all name the home's key":                          {true, true, home, 12, id.newDID, ""},
	} {
		for _, participant := range []bool{true, false} {
			pins, others := NewPinStore(), map[string]*httptest.Server{}
			if c.up {
				others[knownA] = home
			}
			_, client, _ := knownKeyReader(t, id, c.team, others, true, pins)
			if c.saved {
				saveKnown(t, pins, id, knownState{knownA, id.rotate, id.newDID})
			}
			agent := AgentView{Alias: "alice", DIDAW: id.stableID, IdentityScope: IdentityModeGlobal, sameServiceParticipant: participant}
			if c.rowSeed != 0 {
				agent.DIDKey, agent.EncryptionKey = ComputeDIDKey(seededKey(c.rowSeed).Public().(ed25519.PublicKey)), encryptionKey(c.rowSeed)
			}
			to, err := client.e2eeRecipientFromAgent(context.Background(), agent)
			if to.DID != c.to || (err == nil) != (c.code == "") || err != nil && (DescribeError(err).Code != c.code || !strings.Contains(err.Error(), "Nothing was sent")) {
				t.Errorf("%s, a participant %v: to %q, %v; want %q, %q", name, participant, to.DID, err, c.to, c.code)
			}
			if err == nil && to.EncryptionKey.EncryptionKeyID != encryptionKey(12).EncryptionKeyID {
				t.Errorf("%s: encrypted to %s", name, to.EncryptionKey.EncryptionKeyID)
			}
		}
	}
}

// What an entry holds names no key for a message that goes to an address which
// its registry no longer has: the home says it, and without one nobody does.
func TestAnEntryDoesNotSayWhomAMessageIsBoundTo(t *testing.T) {
	id := newCheckpointIdentity(t)
	gone := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"detail":{"code":"address_not_found","message":"Address not found"}}`, http.StatusNotFound)
	}))
	defer gone.Close()
	for name, c := range map[string]struct {
		home bool
		want string
	}{"with a home": {true, id.newDID}, "without one": {false, ""}} {
		pins := NewPinStore()
		pinFor(pins, id, id.oldDID)
		others := map[string]*httptest.Server{}
		if c.home {
			saveKnown(t, pins, id, knownState{knownA, id.create, id.oldDID})
			others[knownA] = identityRegistry(t, id, id.newDID, id.create, id.rotate)
		}
		_, client, _ := knownKeyReader(t, id, gone, others, true, pins)
		client.resolver.(*ChainResolver).Pin = &PinResolver{Store: pins} // As the program has it.
		env := &MessageEnvelope{Type: "mail", To: "acme.com/alice", Body: "hello", AllowStoredRouteGlobalBinding: true}
		if _, err := client.signEnvelope(context.Background(), env); err != nil || env.ToDID != c.want {
			t.Errorf("%s, a mail that goes on in its thread: bound to %q, %v; want %q", name, env.ToDID, err, c.want)
		}
		env = &MessageEnvelope{Type: "mail", To: "acme.com/alice", Body: "hello", AllowStoredRouteGlobalBinding: true, RequireRecipientBinding: true}
		if _, err := client.signEnvelope(context.Background(), env); (err == nil) != c.home {
			t.Errorf("%s, one that must be bound: %v", name, err)
		}
	}
}

// A client that runs on reads a mail, and then the owner changes the key at the
// one registry there is. What the client kept is its own old answer: it asks
// once more, and never calls it two registries that differ.
func TestAChangedKeyIsReadAgainForASend(t *testing.T) {
	id := newCheckpointIdentity(t)
	encryptionKey := func(seed byte) *EncryptionKeyAssertion {
		assertion, err := BuildEncryptionKeyAssertion(seededKey(seed), ComputeDIDKey(seededKey(seed).Public().(ed25519.PublicKey)), id.stableID, bytes.Repeat([]byte{seed}, 32), "", time.Now().Add(-time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return assertion
	}
	seedOf := map[string]byte{id.oldDID: 11, id.newDID: 12}
	before, after := identityRegistry(t, id, id.oldDID, id.create), identityRegistry(t, id, id.newDID, id.create, id.rotate)
	for name, c := range map[string]struct {
		addressed, changed bool
		named, to          string // The key that the row, or the address's registry, names; whom it goes to.
		asked              int32
	}{
		"no address, the key changed":                    {false, true, id.newDID, id.newDID, 1},
		"no address, the key changed, the row is behind": {false, true, id.oldDID, "", 1},
		"no address, nothing changed":                    {false, false, id.oldDID, id.oldDID, 1},
		"by address, the key changed":                    {true, true, id.newDID, id.newDID, 1},
		"by address, nothing changed":                    {true, false, id.oldDID, id.oldDID, 0},
	} {
		var changed atomic.Bool
		var asked atomic.Int32
		only := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/key") {
				asked.Add(1)
			}
			if changed.Load() {
				after.Config.Handler.ServeHTTP(w, r)
				return
			}
			before.Config.Handler.ServeHTTP(w, r)
		}))
		url, client, read := knownKeyReader(t, id, only, nil, true, NewPinStore())
		if got := read(c.addressed, id.oldDID, "2026-11-01T00:00:00Z"); got != Verified {
			t.Fatalf("%s: the mail before: %s", name, got)
		}
		changed.Store(c.changed)
		asked.Store(0)
		to, err := "", error(nil)
		if c.addressed {
			who := &ResolvedIdentity{DID: c.named, StableID: id.stableID, RegistryURL: url, ResolvedVia: resolvedViaExternalRegistry}
			if err = client.checkRecipient(context.Background(), "acme.com/alice", who); err == nil {
				to = who.DID
			}
		} else {
			var sealed E2EERecipientKey
			sealed, err = client.e2eeRecipientFromAgent(context.Background(), AgentView{Alias: "alice", DIDAW: id.stableID, DIDKey: c.named,
				EncryptionKey: encryptionKey(seedOf[c.named]), IdentityScope: IdentityModeGlobal, sameServiceParticipant: true})
			to = sealed.DID
		}
		if to != c.to || (err == nil) != (c.to != "") || err != nil && DescribeError(err).Code != ErrorCodeRecipientRegistryUnavailable {
			t.Errorf("%s: to %q, %v; want %q", name, to, err, c.to)
		}
		if asked.Load() != c.asked {
			t.Errorf("%s: the key was asked for %d times, want %d", name, asked.Load(), c.asked)
		}
		only.Close()
	}
}

// A sender whom a fork's mark at the home refuses is nobody to write to either.
func TestNothingIsSentToAForkedIdentity(t *testing.T) {
	id := newCheckpointIdentity(t)
	home := identityRegistry(t, id, id.oldDID, id.create)
	for _, marked := range []bool{false, true} {
		pins := NewPinStore()
		url, client, _ := knownKeyReader(t, id, home, nil, true, pins)
		saveKnown(t, pins, id, knownState{url, id.create, id.oldDID})
		if marked {
			forks := map[string]map[string]int{}
			markFork(forks, url, id.stableID, 2)
			if err := pins.setRootField(forkedIdentitiesField, forks, len(forks)); err != nil {
				t.Fatal(err)
			}
		}
		_, _, err := client.recipientKey(context.Background(), client.addressRegistry(), "acme.com/alice", url, id.stableID, id.oldDID, false)
		if (err != nil) != marked {
			t.Errorf("marked %v: %v", marked, err)
		}
	}
}
