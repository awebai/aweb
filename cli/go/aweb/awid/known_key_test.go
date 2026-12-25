package awid

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// A registry answers for an identity that this reader knows from another one:
// for a sender with an address that is known or new, and for one without.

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
func knownKeyReader(t *testing.T, id checkpointIdentity, asked *httptest.Server, elsewhere *httptest.Server, teams bool, pins *PinStore) (url string, read func(addressed bool, key, receivedAt string) VerificationStatus) {
	t.Helper()
	url = registryTestOrigin(t, "asked.registry.test", asked.URL)
	routes := map[string]string{"asked.registry.test": asked.URL}
	if elsewhere != nil {
		routes["a.registry.test"] = elsewhere.URL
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
	c, err := New("http://example")
	if err != nil {
		t.Fatal(err)
	}
	c.SetPinStore(pins, "")
	c.SetResolver(&ChainResolver{Team: w.chain.Team, DeliveryTeamRegistry: resolver(teamURL, ""), Registry: resolver(teamURL, "team.example")})
	return url, func(addressed bool, key, receivedAt string) VerificationStatus {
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

func TestAReplacedKeyIsRefusedAsOftenAsItComes(t *testing.T) {
	id := newCheckpointIdentity(t)
	for name, addressed := range map[string][3]bool{
		"with an address": {true, true, true}, "without one": {false, false, false}, "with an address and then without": {true, false, false}, "without one and then with": {false, true, true},
	} {
		for _, newClient := range []bool{false, true} {
			registry := identityRegistry(t, id, id.oldDID, id.create)
			pins := NewPinStore()
			pinFor(pins, id, id.newDID)
			saveKnown(t, pins, id, knownState{knownA, id.rotate, id.newDID})
			url, read := knownKeyReader(t, id, registry, nil, true, pins)
			for mail, withAddress := range addressed {
				if newClient {
					url, read = knownKeyReader(t, id, registry, nil, true, pins)
				}
				if got := read(withAddress, id.oldDID, ""); got != IdentityMismatch {
					t.Errorf("%s, a new client each time %v, mail %d under the replaced key: %s", name, newClient, mail+1, got)
				}
			}
			if pin := pins.Pins[id.stableID]; pin.DIDKey != id.newDID {
				t.Errorf("%s: the pin moved back to the replaced key", name)
			}
			if saved := checkpointsOf(t, pins)[url][id.stableID]; saved != nil {
				t.Errorf("%s: a refused answer was saved: %+v", name, saved)
			}
		}
	}
}

func TestAnAnswerAccountsForEveryKeyThatIsKnown(t *testing.T) {
	id := newCheckpointIdentity(t)
	start := func() *httptest.Server { return identityRegistry(t, id, id.oldDID, id.create) }
	whole := func() *httptest.Server { return identityRegistry(t, id, id.newDID, id.create, id.rotate) }
	first := func(at string) knownState { return knownState{at, id.create, id.oldDID} }
	second := func(at string) knownState { return knownState{at, id.rotate, id.newDID} }
	const here = "asked"
	const before, after = "2026-11-01T12:00:00Z", "2026-11-03T12:00:00Z" // the key was replaced on the 2nd
	for name, c := range map[string]struct {
		asked      *httptest.Server
		elsewhere  *httptest.Server
		teams      bool
		signed     string
		receivedAt string
		known      []knownState
		want       VerificationStatus
		refused    bool
	}{
		"nothing is known":              {start(), nil, true, id.oldDID, after, nil, Verified, false},
		"the replaced key":              {start(), whole(), true, id.oldDID, after, []knownState{second(knownA)}, IdentityMismatch, true},
		"an honest move":                {whole(), nil, true, id.newDID, after, []knownState{second(knownA)}, Verified, false},
		"a key replaced after the move": {whole(), nil, true, id.newDID, after, []knownState{first(knownA)}, Verified, false},
		"two registries, one with a key that this one lacks":    {start(), whole(), true, id.oldDID, after, []knownState{first(knownB), second(knownA)}, IdentityMismatch, true},
		"two registries, and this one has both keys":            {whole(), nil, true, id.newDID, after, []knownState{first(knownA), second(knownB)}, Verified, false},
		"the team's registry has a state, and decides alone":    {start(), nil, true, id.oldDID, after, []knownState{first(here), second(knownA)}, Verified, false},
		"another registry has a state, and does not":            {start(), whole(), false, id.oldDID, after, []knownState{first(here), second(knownA)}, IdentityMismatch, true},
		"a state that cannot be read":                           {whole(), nil, true, id.newDID, after, []knownState{{knownA, id.rotate, ""}}, VerificationStale, true},
		"an old mail, whose key was replaced here":              {whole(), nil, true, id.oldDID, before, []knownState{second(knownA)}, Verified, false},
		"an old mail, whose key was replaced elsewhere":         {start(), whole(), true, id.oldDID, before, []knownState{second(knownA)}, Verified, true},
		"an old mail, and the registry elsewhere is not there":  {start(), nil, true, id.oldDID, before, []knownState{second(knownA)}, VerificationStale, true},
		"an old mail, through a registry that is not the teams": {start(), whole(), false, id.oldDID, before, []knownState{second(knownA)}, Verified, true},
	} {
		for kind, addressed := range map[string]bool{"with an address": true, "without one": false} {
			if !addressed && !c.teams {
				continue
			}
			pins := NewPinStore()
			url, read := knownKeyReader(t, id, c.asked, c.elsewhere, c.teams, pins)
			var states []knownState
			for _, s := range c.known {
				if s.at == here {
					s.at = url
				}
				states = append(states, s)
			}
			saveKnown(t, pins, id, states...)
			heads := func() string { return string(mustJSON(t, checkpointsOf(t, pins))) }
			was := heads()
			if got := read(addressed, c.signed, c.receivedAt); got != c.want {
				t.Errorf("%s, %s: %s, want %s", name, kind, got, c.want)
			}
			if c.refused && (heads() != was || len(pins.Pins) != 0) {
				t.Errorf("%s, %s: something of a refused answer was saved: %s, pins %v", name, kind, heads(), pins.Pins)
			}
			if !c.refused && checkpointsOf(t, pins)[url][id.stableID] == nil {
				t.Errorf("%s, %s: nothing was saved", name, kind)
			}
		}
	}
}

// An ordinary mail costs no read more. The whole log is read only for a key that
// is known elsewhere and is not the current one here.
func TestTheWholeLogIsReadOnlyForAnotherKnownKey(t *testing.T) {
	id := newCheckpointIdentity(t)
	for name, c := range map[string]struct {
		known []knownState
		logs  int64
	}{
		"nothing elsewhere":           {nil, 0},
		"the current key elsewhere":   {[]knownState{{knownA, id.rotate, id.newDID}}, 0},
		"an earlier key elsewhere":    {[]knownState{{knownA, id.create, id.oldDID}}, 1},
		"earlier keys at two of them": {[]knownState{{knownA, id.create, id.oldDID}, {knownB, id.create, id.oldDID}}, 1},
	} {
		served := identityRegistry(t, id, id.newDID, id.create, id.rotate)
		var logs atomic.Int64
		counted := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/log") {
				logs.Add(1)
			}
			served.Config.Handler.ServeHTTP(w, r)
		}))
		defer counted.Close()
		pins := NewPinStore()
		url, read := knownKeyReader(t, id, counted, nil, false, pins)
		saveKnown(t, pins, id, append(c.known, knownState{url, id.rotate, id.newDID})...)
		if got := read(true, id.newDID, ""); got != Verified || logs.Load() != c.logs {
			t.Errorf("%s: %s, the log read %d times; want %d", name, got, logs.Load(), c.logs)
		}
	}
}

// What another check accepts meanwhile is not passed over.
func TestAnAnswerIsNotSavedPastAKeyLearnedMeanwhile(t *testing.T) {
	id := newCheckpointIdentity(t)
	pins := NewPinStore()
	c := &Client{}
	c.SetPinStore(pins, "")
	saveKnown(t, pins, id, knownState{knownB, id.rotate, id.newDID})
	write := identityCheckpointWrite{RegistryURL: knownA, StableID: id.stableID, Head: &VerifiedLogHead{Seq: 1, EntryHash: id.create.EntryHash, CurrentDIDKey: id.oldDID}}
	if err := c.saveIdentityCheckpoint(write); !errors.Is(err, errKnownKeysChanged) || checkpointsOf(t, pins)[knownA] != nil {
		t.Fatalf("saved: %v", err)
	}
	write.History = []string{id.oldDID, id.newDID}
	if err := c.saveIdentityCheckpoint(write); err != nil {
		t.Fatal(err)
	}
}
