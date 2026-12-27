package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// The cases of one ID, one home registry that this client shares with
// channel-core (test-vectors/trust/identity-home-v1.json).

type homeVectorCase struct {
	Name    string            `json:"name"`
	Senders []string          `json:"senders"`
	Saved   map[string]string `json:"saved"`
	Entry   *struct {
		Key       string `json:"key"`
		Confirmed bool   `json:"confirmed"`
	} `json:"entry"`
	LeadsTo       string             `json:"leads_to"`
	Serves        map[string]*string `json:"serves"`
	UnreadHistory []string           `json:"unread_history"`
	KeyWithoutLog map[string]string  `json:"key_without_log"`
	AnnouncedBy   string             `json:"announced_by"`
	ForkedAt      []string           `json:"forked_at"`
	RowKey        string             `json:"row_key"`
	ForAnother    bool               `json:"for_another"`
	MailKey       string             `json:"mail_key"`
	ReceivedAt    string             `json:"received_at"`
	Status        VerificationStatus `json:"status"`
	SavedAfter    map[string]string  `json:"saved_after"`
	EntryAfter    *string            `json:"entry_after"`
	SentTo        *string            `json:"sent_to"`
	Sent          bool               `json:"sent"`
	Code          *string            `json:"code"`
	NoAddress     bool               `json:"no_address"`
}

type homeVectors struct {
	Schema   string                      `json:"schema"`
	StableID string                      `json:"stable_id"`
	Keys     map[string]string           `json:"keys"`
	Seeds    map[string]string           `json:"key_seeds"`
	Logs     map[string][]DidKeyEvidence `json:"logs"`
	Received []homeVectorCase            `json:"senders"`
	OldMail  []homeVectorCase            `json:"old_mail"`
	Sends    []homeVectorCase            `json:"sends"`
	Replaces []struct {
		File   string             `json:"file"`
		Name   string             `json:"name"`
		Status VerificationStatus `json:"status"`
	} `json:"replaces"`
}

func loadHomeVectors(t *testing.T) homeVectors {
	t.Helper()
	raw, err := os.ReadFile("../../../../test-vectors/trust/identity-home-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v homeVectors
	if err := json.Unmarshal(raw, &v); err != nil || v.Schema != "aweb.trust.identity-home.v1" || len(v.Received) == 0 || len(v.OldMail) == 0 || len(v.Sends) == 0 {
		t.Fatalf("schema %q, %d, %d and %d cases: %v", v.Schema, len(v.Received), len(v.OldMail), len(v.Sends), err)
	}
	return v
}

// replacedRow is the status that the rule gives a row of an older shared file, or
// the row's own.
func replacedRow(t *testing.T, file, name string, own VerificationStatus) VerificationStatus {
	t.Helper()
	for _, row := range loadHomeVectors(t).Replaces {
		if row.File == file && row.Name == name {
			return row.Status
		}
	}
	return own
}

const homeVectorAddress, homeVectorOther = "acme.com/alice", "known.example/alice"

type homeVectorWorld struct {
	client *Client
	pins   *PinStore
	sender ReceivedSender
}

func (v homeVectors) world(t *testing.T, c homeVectorCase, how string) homeVectorWorld {
	t.Helper()
	pins := NewPinStore()
	heads := map[string]map[string]*VerifiedLogHead{}
	last := func(name string) DidKeyEvidence { log := v.Logs[name]; return log[len(log)-1] }
	stateKey := ""
	for registry, name := range c.Saved {
		head := last(name)
		stateKey = head.NewDIDKey
		heads[registry] = map[string]*VerifiedLogHead{v.StableID: {Seq: head.Seq, EntryHash: head.EntryHash, StateHash: head.StateHash, CurrentDIDKey: head.NewDIDKey}}
	}
	if err := pins.setRootField(receivedHeadsField, heads, len(heads)); err != nil {
		t.Fatal(err)
	}
	entryKey, confirmed := "", true
	if c.Entry != nil {
		entryKey, confirmed = v.Keys[c.Entry.Key], c.Entry.Confirmed
	} else if how == "known address" {
		entryKey = stateKey
	}
	if entryKey != "" {
		at := homeVectorOther
		if how == "known address" {
			at = homeVectorAddress
		}
		pins.StorePin(v.StableID, at, "", "")
		pins.Pins[v.StableID].StableID, pins.Pins[v.StableID].DIDKey = v.StableID, entryKey
		if confirmed {
			pins.Pins[v.StableID].ConfirmedBy = "registry"
		}
	}
	forks := map[string]map[string]int{}
	for _, registry := range c.ForkedAt {
		markFork(forks, registry, v.StableID, 2)
	}
	if err := pins.setRootField(forkedIdentitiesField, forks, len(forks)); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		registry := "https://" + strings.Split(r.Host, ":")[0]
		name, served := c.Serves[registry]
		key, keyOnly := c.KeyWithoutLog[registry]
		switch {
		case !keyOnly && (!served || name == nil):
			http.Error(w, "{}", http.StatusServiceUnavailable)
		case strings.Contains(r.URL.Path, "/addresses/"):
			current := v.Keys[key]
			if !keyOnly && v.Logs[*name] != nil {
				current = last(*name).NewDIDKey
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"address_id": "a", "domain": "acme.com", "name": "alice", "did_aw": v.StableID, "current_did_key": current, "created_at": "2026-11-01T00:00:00Z"})
		case keyOnly && strings.HasSuffix(r.URL.Path, "/key"):
			_ = json.NewEncoder(w).Encode(map[string]any{"did_aw": v.StableID, "current_did_key": v.Keys[key], "id_tree": map[string]any{"enrolled": false}})
		case keyOnly || slices.Contains(c.UnreadHistory, registry) && strings.HasSuffix(r.URL.Path, "/log"):
			http.Error(w, "{}", http.StatusServiceUnavailable)
		case v.Logs[*name] == nil: // no such ID
			http.Error(w, "{}", http.StatusNotFound)
		case strings.HasSuffix(r.URL.Path, "/key"):
			head := last(*name)
			_ = json.NewEncoder(w).Encode(map[string]any{"did_aw": v.StableID, "current_did_key": head.NewDIDKey, "id_tree": map[string]any{"enrolled": false}, "log_head": head, "encryption_key": v.encryptionKey(t, head.NewDIDKey)})
		default:
			_ = json.NewEncoder(w).Encode(v.Logs[*name])
		}
	}))
	t.Cleanup(server.Close)
	registries := server.Client()
	registries.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
	registries.Transport.(*http.Transport).DialContext = dialOnly(server.Listener.Addr().String())
	record := func(registry string) string {
		return "awid=v1; controller=" + v.Keys["K1"] + "; registry=" + registry + ";"
	}
	dns := senderRegistryTXT{"_awid.acme.com": record(c.LeadsTo), "_awid.known.example": record("https://a.registry.test")}
	resolver := func(url, domain string) *RegistryResolver {
		r := NewRegistryResolver(registries, dns)
		r.pinnedHTTPClient = registries
		r.setRegistryPolicy(url, domain)
		return r
	}
	own := seededKey(21)
	client, err := NewWithIdentity("http://example", own, ComputeDIDKey(own.Public().(ed25519.PublicKey)))
	if err != nil {
		t.Fatal(err)
	}
	client.SetPinStore(pins, "")
	// Without an address and a home, the registry of the team is asked.
	client.SetResolver(&ChainResolver{Team: &TeamRosterResolver{TeamID: "crew:team.example"},
		DeliveryTeamRegistry: resolver(c.LeadsTo, ""), Registry: resolver("https://team.registry.test", "team.example")})
	sender := ReceivedSender{Alias: "alice", DID: v.Keys[c.MailKey], StableID: v.StableID, ReceivedAt: c.ReceivedAt,
		Membership: &SenderMembership{TeamID: "crew:team.example", State: "active", MemberDIDAW: v.StableID, MemberDIDKey: v.Keys[c.RowKey]}}
	if how != "none" {
		sender.Address = homeVectorAddress
	}
	if c.AnnouncedBy != "" {
		seed, err := hex.DecodeString(v.Seeds[c.AnnouncedBy])
		if err != nil {
			t.Fatal(err)
		}
		sender.Rotation = announcedRotation(t, seed, v.Keys[c.MailKey])
	}
	return homeVectorWorld{client: client, pins: pins, sender: sender}
}

// states are the saved states, by the log that each ends in.
func (v homeVectors) states(t *testing.T, pins *PinStore) map[string]string {
	t.Helper()
	states := map[string]string{}
	for registry, ids := range checkpointsOf(t, pins) {
		head := ids[v.StableID]
		states[registry] = "?"
		for name, log := range v.Logs {
			if len(log) == head.Seq && log[len(log)-1].EntryHash == head.EntryHash {
				states[registry] = name
			}
		}
	}
	return states
}

func TestIdentityHomeVectors(t *testing.T) {
	v := loadHomeVectors(t)
	oldMail := func(c homeVectorCase) homeVectorCase {
		if c.Senders == nil {
			c.Senders = []string{"known address", "new address", "none"}
		}
		return c
	}
	for _, c := range append(slices.Clone(v.Received), v.OldMail...) {
		for _, how := range oldMail(c).Senders {
			w := v.world(t, c, how)
			status, address := Verified, w.pins.Addresses[homeVectorAddress]
			before := ""
			if pin := w.pins.Pins[v.StableID]; pin != nil {
				before = pin.DIDKey
			}
			if c.ForAnother {
				status = IdentityMismatch // checkRecipientBinding comes first.
			}
			for mail := 1; mail <= 3; mail++ {
				if got, _ := w.client.NormalizeReceivedSender(context.Background(), status, w.sender); got != c.Status {
					t.Errorf("%s, %s, message %d: %s, want %s", c.Name, how, mail, got, c.Status)
				}
			}
			if got := v.states(t, w.pins); mustJSON(t, got) != mustJSON(t, c.SavedAfter) {
				t.Errorf("%s, %s: the states are %v, want %v", c.Name, how, got, c.SavedAfter)
			}
			after := ""
			if pin := w.pins.Pins[v.StableID]; pin != nil {
				after = pin.DIDKey
			}
			switch {
			case how == "known address" && c.EntryAfter != nil && after != v.Keys[*c.EntryAfter]:
				t.Errorf("%s, %s: the entry has %s, want %s", c.Name, how, after, *c.EntryAfter)
			case c.Status != Verified && (after != before || w.pins.Addresses[homeVectorAddress] != address):
				t.Errorf("%s, %s: the entry changed from %q to %q", c.Name, how, before, after)
			}
		}
	}
}

func TestIdentityHomeVectorsOfSending(t *testing.T) {
	v := loadHomeVectors(t)
	for _, c := range v.Sends {
		w := v.world(t, c, "known address")
		if c.Sent {
			// A reply in the thread of a person without an address names their ID:
			// no key is needed, and no registry is asked.
			env := &MessageEnvelope{Type: "mail", To: v.StableID, ToStableID: v.StableID, Body: "hello", AllowStoredRouteGlobalBinding: true}
			if _, err := w.client.signEnvelope(context.Background(), env); err != nil || env.ToStableID != v.StableID {
				t.Errorf("%s: %v, to %q", c.Name, err, env.ToStableID)
			}
			continue
		}
		want, code := "", ""
		if c.SentTo != nil {
			want = v.Keys[*c.SentTo]
		}
		if c.Code != nil {
			code = *c.Code
		}
		check := func(what, to string, err error) {
			t.Helper()
			if to != want || (err == nil) != (want != "") || err != nil && !strings.Contains(err.Error(), "Nothing was sent") || code != "" && DescribeError(err).Code != code {
				t.Errorf("%s, %s: to %q, %v; want %q, %q", c.Name, what, to, err, want, code)
			}
		}
		before := len(checkpointsOf(t, w.pins))
		if c.NoAddress {
			// Whom the service names as a participant, by their row.
			agent := AgentView{Alias: "alice", DIDAW: v.StableID, DIDKey: v.Keys[c.RowKey], IdentityScope: IdentityModeGlobal, sameServiceParticipant: true}
			if agent.DIDKey != "" {
				agent.EncryptionKey = v.encryptionKey(t, agent.DIDKey)
			}
			to, err := w.client.e2eeRecipientFromAgent(context.Background(), agent)
			check("sealed", to.DID, err)
			if len(checkpointsOf(t, w.pins)) != before {
				t.Errorf("%s: a send made a home", c.Name)
			}
			continue
		}
		sealed, err := w.client.resolveSealedRecipient(context.Background(), "mail", homeVectorAddress)
		to := ""
		if sealed != nil {
			to = sealed.DID
		}
		check("sealed", to, err)
		env := &MessageEnvelope{Type: "mail", To: homeVectorAddress, Body: "hello", RequireRecipientBinding: true}
		if _, err = w.client.signEnvelope(context.Background(), env); err != nil {
			env.ToDID = ""
		}
		check("bound", env.ToDID, err)
		if len(checkpointsOf(t, w.pins)) != before {
			t.Errorf("%s: a send made a home", c.Name)
		}
	}
}

func dialOnly(address string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
}

// announcedRotation is an announcement, signed now by the key of seed, that
// newDID follows it.
func announcedRotation(t *testing.T, seed []byte, newDID string) *RotationAnnouncement {
	t.Helper()
	key := ed25519.NewKeyFromSeed(seed)
	old, now := ComputeDIDKey(key.Public().(ed25519.PublicKey)), time.Now().UTC().Format(time.RFC3339)
	signature, err := SignRotation(key, old, newDID, now)
	if err != nil {
		t.Fatal(err)
	}
	return &RotationAnnouncement{OldDID: old, NewDID: newDID, Timestamp: now, OldKeySignature: signature}
}

// encryptionKey is one that the key did of the vectors has signed.
func (v homeVectors) encryptionKey(t *testing.T, did string) *EncryptionKeyAssertion {
	t.Helper()
	for name, key := range v.Keys {
		if key != did {
			continue
		}
		seed, err := hex.DecodeString(v.Seeds[name])
		if err != nil {
			t.Fatal(err)
		}
		assertion, err := BuildEncryptionKeyAssertion(ed25519.NewKeyFromSeed(seed), did, v.StableID, seed, "", time.Now().Add(-time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return assertion
	}
	t.Fatalf("no key %s", did)
	return nil
}
