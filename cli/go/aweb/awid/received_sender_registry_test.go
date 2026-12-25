package awid

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// senderRegistryTXT answers _awid records by name; any other name has none.
type senderRegistryTXT map[string]string

func (m senderRegistryTXT) LookupTXT(_ context.Context, name string) ([]string, error) {
	if record, ok := m[strings.ToLower(name)]; ok {
		return []string{record}, nil
	}
	return nil, &notFoundTXT{}
}

type notFoundTXT struct{}

func (*notFoundTXT) Error() string { return "no such host" }

// countingRegistry answers status requests with status, when set, and every
// other request 404, counting what it was asked.
type countingRegistry struct {
	mu     sync.Mutex
	status map[string]any
	asked  []string
}

func (r *countingRegistry) RoundTrip(req *http.Request) (*http.Response, error) {
	r.mu.Lock()
	r.asked = append(r.asked, req.Method+" "+req.URL.Path)
	status := r.status
	r.mu.Unlock()
	if req.Method == http.MethodPost && req.URL.Path == idStatusPath && status != nil {
		raw, _ := json.Marshal(status)
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw)), Request: req}, nil
	}
	return &http.Response{StatusCode: 404, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"detail":"not found"}`)), Request: req}, nil
}

func (r *countingRegistry) requests() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.asked...)
}

// senderRegistryWorld is a recipient whose delivery team's registry is
// teamURL, and a sender presenting the vector chain alice -> bob, whose domain
// example.com an _awid record may route to selectedURL.
type senderRegistryWorld struct {
	client   *Client
	chain    *ChainResolver
	team     *countingRegistry
	selected *countingRegistry
	sender   ReceivedSender
	status   map[string]any
}

const (
	senderTeamURL     = "https://team-registry.example"
	senderSelectedURL = "https://id-registry.example"
)

func newSenderRegistryWorld(t *testing.T, record string) senderRegistryWorld {
	t.Helper()
	v := loadStatusVectors(t)
	var bundle map[string]any
	var subject IDChainSubject
	var statusName string
	for _, test := range v.Cases {
		if test.Name != "human-leaf-is-itself" {
			continue
		}
		certificates := make([]any, 0, len(test.Chain))
		for _, name := range test.Chain {
			certificates = append(certificates, v.Certificates[name].Signed)
		}
		bundle = map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": certificates}
		subject = IDChainSubject{ID: test.Subject["id"].(string), DIDKey: test.Subject["did_key"].(string)}
		statusName = test.Status
	}
	if bundle == nil {
		t.Fatal("the vectors have no human-leaf-is-itself case")
	}
	status := vectorEvidence(t, v, statusName).Status
	txt := senderRegistryTXT{}
	if record != "" {
		txt["_awid.example.com"] = strings.ReplaceAll(record, "CONTROLLER", openEpochKey(status))
	}
	team, selected := &countingRegistry{}, &countingRegistry{}
	registry := NewRegistryResolver(&http.Client{Transport: team}, txt)
	if err := registry.TrustRegistryOrigin(senderTeamURL); err != nil {
		t.Fatal(err)
	}
	if err := registry.SetFallbackRegistryURL(senderTeamURL); err != nil {
		t.Fatal(err)
	}
	// A registry learned from DNS is reached through the pinned transport.
	registry.pinnedHTTPClient = &http.Client{Transport: selected}
	chain := &ChainResolver{Team: &TeamRosterResolver{TeamID: "crew:team.example"}, DeliveryTeamRegistry: registry}
	pins := NewPinStore()
	path := filepath.Join(t.TempDir(), "known_agents.yaml")
	if err := pins.Save(path); err != nil {
		t.Fatal(err)
	}
	c := &Client{resolver: chain}
	c.SetPinStore(pins, path)
	return senderRegistryWorld{
		client: c, chain: chain, team: team, selected: selected, status: status,
		sender: ReceivedSender{Alias: "bob", DID: subject.DIDKey, StableID: subject.ID, IDChain: bundle,
			Membership: &SenderMembership{TeamID: "crew:team.example", State: "active", MemberDIDAW: subject.ID}},
	}
}

func (w senderRegistryWorld) normalize(t *testing.T) VerificationStatus {
	t.Helper()
	got, _ := w.client.NormalizeReceivedSender(context.Background(), Verified, w.sender)
	return got
}

// The registry the presented chain selects decides: its status evidence must
// verify the chain for this sender and key before its key log is read, and
// the team's registry is never asked instead (aweb-adyx.43.2; the conditions
// on aweb-adyx.11.6.2).
func TestAnAddresslessSenderIsCheckedAtTheRegistryTheirChainSelects(t *testing.T) {
	record := "awid=v1; controller=CONTROLLER; registry=" + senderSelectedURL + ";"

	t.Run("a chain the selected registry verifies has its key read there", func(t *testing.T) {
		w := newSenderRegistryWorld(t, record)
		w.selected.status = w.status
		url, _, decided := w.client.senderChainRegistry(context.Background(), w.chain, senderTeamURL, nil, w.sender)
		if !decided || url != senderSelectedURL {
			t.Fatalf("selected %q, decided %v; want %s", url, decided, senderSelectedURL)
		}
		// The key log at the selected registry is not served here: no key,
		// no verification, and still no question to the team's registry.
		if got := w.normalize(t); got != VerificationStale {
			t.Fatalf("status %s, want %s with no key log", got, VerificationStale)
		}
		asked := strings.Join(w.selected.requests(), ",")
		if !strings.Contains(asked, "POST "+idStatusPath) || !strings.Contains(asked, "/key") {
			t.Fatalf("the selected registry was asked %s, want the status and then the key", asked)
		}
		if n := len(w.team.requests()); n != 0 {
			t.Fatalf("the team's registry was asked %v", w.team.requests())
		}
	})

	t.Run("a selected registry that does not hold the ID decides it is not verified", func(t *testing.T) {
		w := newSenderRegistryWorld(t, record)
		held := map[string]any{}
		for k, v := range w.status {
			held[k] = v
		}
		var kept []any
		for _, row := range w.status["identities"].([]any) {
			if row.(map[string]any)["id"] != w.sender.StableID {
				kept = append(kept, row)
			}
		}
		held["identities"], held["missing"] = kept, []any{w.sender.StableID}
		w.selected.status = held
		if got := w.normalize(t); got != VerificationStale {
			t.Fatalf("status %s, want %s", got, VerificationStale)
		}
		if asked := strings.Join(w.selected.requests(), ","); strings.Contains(asked, "/key") {
			t.Fatalf("the key was read where the chain does not verify: %s", asked)
		}
		if n := len(w.team.requests()); n != 0 {
			t.Fatalf("the team's registry was asked %v", w.team.requests())
		}
	})

	t.Run("a selected registry that cannot be read decides nothing", func(t *testing.T) {
		w := newSenderRegistryWorld(t, record)
		if got := w.normalize(t); got != VerificationStale {
			t.Fatalf("status %s, want %s", got, VerificationStale)
		}
		if n := len(w.team.requests()); n != 0 {
			t.Fatalf("the team's registry was asked %v", w.team.requests())
		}
	})

	// The selection rests on evidence independent of the registry: the
	// domain's _awid record names the controller whose key must have signed
	// the namespace the chain hangs from (aweb-adyx.43.7). A record naming
	// another controller decides nothing, even when the registry it names
	// serves status that would verify the chain: no key is read there and
	// the team's registry is not asked.
	t.Run("a record whose controller did not sign the chain decides nothing", func(t *testing.T) {
		other := "awid=v1; controller=did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK; registry=" + senderSelectedURL + ";"
		w := newSenderRegistryWorld(t, other)
		w.selected.status = w.status
		if url, _, decided := w.client.senderChainRegistry(context.Background(), w.chain, senderTeamURL, nil, w.sender); decided {
			t.Fatalf("a record naming another controller selected %q", url)
		}
		if got := w.normalize(t); got != VerificationStale {
			t.Fatalf("status %s, want %s", got, VerificationStale)
		}
		if asked := strings.Join(w.selected.requests(), ","); strings.Contains(asked, "/key") {
			t.Fatalf("the key was read on another controller's record: %s", asked)
		}
		if n := len(w.team.requests()); n != 0 {
			t.Fatalf("the team's registry was asked %v", w.team.requests())
		}
	})

	t.Run("a chain for another key selects nothing", func(t *testing.T) {
		w := newSenderRegistryWorld(t, record)
		w.selected.status = w.status
		w.sender.DID = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
		if _, _, decided := w.client.senderChainRegistry(context.Background(), w.chain, senderTeamURL, nil, w.sender); decided {
			t.Fatal("a chain verified for another key selected its registry")
		}
	})
}

// With no chain, a chain whose domain has no _awid record, or one whose
// record names the team's own registry, the delivery team's registry decides,
// as before.
func TestAnAddresslessSenderWithNoSelectionIsCheckedAtTheTeamsRegistry(t *testing.T) {
	for name, c := range map[string]struct {
		record  string
		noChain bool
	}{
		"no chain":                    {record: "awid=v1; controller=CONTROLLER; registry=" + senderSelectedURL + ";", noChain: true},
		"no record":                   {},
		"a record naming no registry": {record: "awid=v1; controller=CONTROLLER;"},
		"the team's own registry":     {record: "awid=v1; controller=CONTROLLER; registry=" + senderTeamURL + ";"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSenderRegistryWorld(t, c.record)
			if c.noChain {
				w.sender.IDChain = nil
			}
			if got := w.normalize(t); got != VerificationStale {
				t.Fatalf("status %s, want %s from a team registry with no key log", got, VerificationStale)
			}
			if asked := strings.Join(w.team.requests(), ","); !strings.Contains(asked, "/key") {
				t.Fatalf("the team's registry was asked %q, want its key read", asked)
			}
			if n := len(w.selected.requests()); n != 0 {
				t.Fatalf("another registry was asked %v", w.selected.requests())
			}
		})
	}
}

// An ID the delivery team's registry already verified keeps its continuity
// there: a presented chain that selects another registry does not move it,
// and no key is read. Without a selection, the team's registry decides as
// before.
func TestAChainDoesNotMoveAnIDTheTeamsRegistryVerified(t *testing.T) {
	record := "awid=v1; controller=CONTROLLER; registry=" + senderSelectedURL + ";"
	w := newSenderRegistryWorld(t, record)
	w.selected.status = w.status
	head := &VerifiedLogHead{Seq: 1, EntryHash: strings.Repeat("a", 64), CurrentDIDKey: w.sender.DID}
	if err := w.client.saveIdentityCheckpoint(identityCheckpointWrite{RegistryURL: senderTeamURL, StableID: w.sender.StableID, Head: head}); err != nil {
		t.Fatal(err)
	}
	if got := w.normalize(t); got != VerificationStale {
		t.Fatalf("status %s, want %s", got, VerificationStale)
	}
	if asked := strings.Join(append(w.team.requests(), w.selected.requests()...), ","); strings.Contains(asked, "/key") {
		t.Fatalf("a key was read: %s", asked)
	}
	w.sender.IDChain = nil
	w.normalize(t)
	if asked := strings.Join(w.team.requests(), ","); !strings.Contains(asked, "/key") {
		t.Fatalf("without a chain the team's registry was asked %q, want its key read", asked)
	}
}

// scriptedDNS answers as a case of the shared table says, and holds the names
// that nobody may look up.
type scriptedDNS struct {
	answers map[string]struct {
		Answer   string   `json:"answer"`
		Registry *string  `json:"registry"`
		Records  []string `json:"records"`
	}
	failure    error
	controller string
	unlisted   []string
}

func (d *scriptedDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	answer, ok := d.answers[strings.TrimPrefix(name, "_awid.")]
	switch {
	case !ok:
		d.unlisted = append(d.unlisted, name)
		return nil, errors.New("not to be looked up")
	case answer.Answer == "none":
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	case answer.Answer == "fails":
		return nil, d.failure
	case answer.Answer == "unusable":
		return answer.Records, nil
	}
	record := "awid=v1; controller=" + d.controller + ";"
	if answer.Registry != nil {
		record += " registry=" + *answer.Registry + ";"
	}
	return []string{record}, nil
}

// asRecipientDNS is the same DNS in the form that a send asks.
type asRecipientDNS struct{ *scriptedDNS }

func (d asRecipientDNS) LookupFederationTXT(ctx context.Context, name string) (FederationTXTLookup, error) {
	records, err := d.LookupTXT(ctx, name)
	switch {
	case err == nil:
		return FederationTXTLookup{Outcome: "record", Records: records}, nil
	case isTXTNotFound(err):
		return FederationTXTLookup{Outcome: "nxdomain"}, nil
	}
	return FederationTXTLookup{}, err
}

// hostsAsked is every registry that was asked, each answering 404.
type hostsAsked struct {
	mu    sync.Mutex
	hosts map[string]bool
}

func (h *hostsAsked) RoundTrip(req *http.Request) (*http.Response, error) {
	h.mu.Lock()
	h.hosts[req.URL.Scheme+"://"+req.URL.Host] = true
	h.mu.Unlock()
	return &http.Response{StatusCode: 404, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"detail":"not found"}`)), Request: req}, nil
}

func (h *hostsAsked) only(want *string) bool {
	return want == nil && len(h.hosts) == 0 || want != nil && len(h.hosts) == 1 && h.hosts[*want]
}

// Which registry this client asks, by the table it shares with channel-core
// (test-vectors/trust/registry-asked-v1.json). A mail or chat to a sender's
// address asks the same registry, and where nobody is asked, nothing is sent
// and the refusal names the domain and what DNS said.
func TestTheRegistryAskedAboutASenderAndForASend(t *testing.T) {
	raw, err := os.ReadFile("../../../../test-vectors/trust/registry-asked-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Vectors []struct {
			Name   string `json:"name"`
			Reader struct {
				Address, Registry *string
				Team              string
				TeamRegistry      *string `json:"team_registry"`
			} `json:"reader"`
			DNS    json.RawMessage `json:"dns"`
			Sender struct {
				Address     *string  `json:"address"`
				IDChain     bool     `json:"id_chain"`
				PermanentID *bool    `json:"permanent_id"`
				NamesDomain *bool    `json:"chain_names_domain"`
				VerifiedAt  []string `json:"verified_at"`
			} `json:"sender"`
			Asked  *string            `json:"asked"`
			Status VerificationStatus `json:"status"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &table); err != nil || len(table.Vectors) < 52 {
		t.Fatalf("%d cases: %v", len(table.Vectors), err)
	}
	value := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	failures := map[string]error{
		"a timeout":            &net.DNSError{Err: "i/o timeout", IsTimeout: true},
		"SERVFAIL":             &net.DNSError{Err: "server misbehaving", IsTemporary: true},
		"a refused connection": &net.DNSError{Err: "read udp: connection refused"},
	}
	for _, c := range table.Vectors {
		for said, failure := range failures {
			t.Run(c.Name+"/"+said, func(t *testing.T) {
				dns := &scriptedDNS{failure: failure}
				if err := json.Unmarshal(c.DNS, &dns.answers); err != nil {
					t.Fatal(err)
				}
				w := newSenderRegistryWorld(t, "")
				dns.controller = openEpochKey(w.status)
				asked := &hostsAsked{hosts: map[string]bool{}}
				registries := &http.Client{Transport: asked}
				reader, team := NewRegistryResolver(registries, dns), NewRegistryResolver(registries, dns)
				reader.pinnedHTTPClient, team.pinnedHTTPClient = registries, registries
				domain, _, err := ParseTeamID(c.Reader.Team)
				if err != nil {
					t.Fatal(err)
				}
				if own, _, ok := splitRegistryAddress(value(c.Reader.Address)); ok {
					err = reader.SetIdentityRegistryURL(value(c.Reader.Registry), own)
				} else {
					err = reader.SetAddresslessReaderRegistryURL(value(c.Reader.Registry), value(c.Reader.TeamRegistry), domain)
				}
				if err != nil {
					t.Fatal(err)
				}
				if err := team.SetFallbackRegistryURL(value(c.Reader.TeamRegistry)); err != nil {
					t.Fatal(err)
				}
				// The roster has a teammate with that address, whom this client
				// asks it about first.
				roster := httptest.NewServer(http.HandlerFunc(func(answer http.ResponseWriter, req *http.Request) {
					if req.URL.Path != "/v1/agents" {
						http.NotFound(answer, req) // An older service: its list is read.
						return
					}
					_ = json.NewEncoder(answer).Encode(ListAgentsResponse{TeamID: c.Reader.Team, Agents: []AgentView{
						{Alias: "carol", DIDKey: w.sender.DID, DIDAW: w.sender.StableID, Address: value(c.Sender.Address), IdentityScope: IdentityModeGlobal}}})
				}))
				defer roster.Close()
				rosterClient, err := NewWithCertificate(roster.URL, seededKey(11), testTeamCertificateFor(t, seededKey(11), "bob", c.Reader.Team))
				if err != nil {
					t.Fatal(err)
				}
				w.client.SetResolver(&ChainResolver{Team: &TeamRosterResolver{Client: rosterClient, TeamID: c.Reader.Team}, DeliveryTeamRegistry: team, Registry: reader,
					External: &StrictFederationExternalResolver{TXTResolver: asRecipientDNS{dns}, HostResolver: &strictTestHosts{},
						HTTPFactory: func(string, []string, int64) (*http.Client, error) { return registries, nil }}})
				sender := w.sender
				sender.Address = value(c.Sender.Address)
				if !c.Sender.IDChain {
					sender.IDChain = nil
				}
				if c.Sender.NamesDomain != nil && !*c.Sender.NamesDomain {
					sender.IDChain = map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": []any{}}
				}
				member := *sender.Membership
				member.TeamID, sender.Membership = c.Reader.Team, &member
				if c.Sender.PermanentID != nil && !*c.Sender.PermanentID {
					sender.StableID = ""
					member.MemberDIDAW, member.MemberDIDKey, member.MemberAlias = "", sender.DID, sender.Alias
				}
				for _, at := range c.Sender.VerifiedAt {
					head := &VerifiedLogHead{Seq: 1, EntryHash: strings.Repeat("a", 64), CurrentDIDKey: sender.DID}
					if err := w.client.saveIdentityCheckpoint(identityCheckpointWrite{RegistryURL: at, StableID: sender.StableID, Head: head}); err != nil {
						t.Fatal(err)
					}
				}
				status, _ := w.client.NormalizeReceivedSender(context.Background(), Verified, sender)
				if !asked.only(c.Asked) || len(dns.unlisted) != 0 {
					t.Errorf("a sender: asked %v, looked up %v; want only %q", asked.hosts, dns.unlisted, value(c.Asked))
				}
				if want := cmp.Or(c.Status, VerificationStale); c.Asked == nil && status != want {
					t.Errorf("nobody was asked: %s; want %s", status, want)
				}
				if sender.Address == "" {
					return
				}
				asked.hosts = map[string]bool{}
				_, err = w.client.resolver.(*ChainResolver).ResolveRecipient(context.Background(), sender.Address)
				if !asked.only(c.Asked) || len(dns.unlisted) != 0 || err == nil {
					t.Errorf("a send: asked %v, looked up %v, %v; want only %q", asked.hosts, dns.unlisted, err, value(c.Asked))
				}
				if strings.Contains(string(c.DNS), `"fails"`) && c.Asked == nil {
					refused := (&RecipientResolutionError{Target: sender.Address, MessageType: "mail", Err: err}).Error()
					for _, word := range []string{"the registry of " + strings.Split(sender.Address, "/")[0] + " could not be looked up in DNS (", failure.(*net.DNSError).Err, "Nothing was sent; send it again later"} {
						if !strings.Contains(refused, word) {
							t.Errorf("a send says %q, without %q", refused, word)
						}
					}
				}
			})
		}
	}
}

// A registry that answers for an ID for the first time may hold only the start
// of its history, where a key that the owner has replaced is still the current
// one. The key that this reader knows from another registry decides, as for a
// sender with an address, and of two registries the longer history.
func TestAnAddresslessSenderKeepsTheirKeyAcrossARegistryMove(t *testing.T) {
	id := newCheckpointIdentity(t)
	const a, b = "https://a.registry.test", "https://b.registry.test"
	type saved struct {
		at, key string
		head    *DidKeyEvidence
	}
	first, second := saved{key: id.oldDID, head: id.create}, saved{key: id.newDID, head: id.rotate}
	at := func(s saved, registry string) saved { s.at = registry; return s }
	start := func() *httptest.Server { return identityRegistry(t, id, id.oldDID, id.create) }
	whole := func() *httptest.Server { return identityRegistry(t, id, id.newDID, id.create, id.rotate) }
	now := time.Now().UTC().Format(time.RFC3339)
	announcedSignature, err := SignRotation(seededKey(11), id.oldDID, id.newDID, now)
	if err != nil {
		t.Fatal(err)
	}
	announced := &RotationAnnouncement{OldDID: id.oldDID, NewDID: id.newDID, Timestamp: now, OldKeySignature: announcedSignature}
	for name, c := range map[string]struct {
		registry *httptest.Server
		signed   string
		known    []saved
		want     VerificationStatus
		// announced is the sender's own word, with the message, for a new key.
		announced *RotationAnnouncement
	}{
		"the replaced key, at a registry with the start of the history":                  {start(), id.oldDID, []saved{at(second, a)}, IdentityMismatch, nil},
		"the present key, at a registry with the whole history":                          {whole(), id.newDID, []saved{at(second, a)}, Verified, nil},
		"the longer history of two decides, against the older key":                       {start(), id.oldDID, []saved{at(first, a), at(second, b)}, IdentityMismatch, nil},
		"the longer history of two decides, for the present key":                         {whole(), id.newDID, []saved{at(first, a), at(second, b)}, Verified, nil},
		"a saved state that cannot be read":                                              {whole(), id.newDID, []saved{{a, "", id.rotate}}, VerificationStale, nil},
		"an ID that this reader does not know":                                           {start(), id.oldDID, nil, Verified, nil},
		"two histories as long, with two keys, and neither decides":                      {whole(), id.newDID, []saved{at(second, a), {b, id.oldDID, id.rotate}}, IdentityMismatch, nil},
		"an old mail under the replaced key, whose owner's present key is the saved one": {whole(), id.oldDID, []saved{at(second, a)}, Verified, nil},
		"a key replaced after the move, which the known key announces":                   {whole(), id.newDID, []saved{at(first, a)}, Verified, announced},
		"a key replaced after the move, which nobody announces":                          {whole(), id.newDID, []saved{at(first, a)}, IdentityMismatch, nil},
	} {
		t.Run(name, func(t *testing.T) {
			teamURL := registryTestOrigin(t, "team.registry.test", c.registry.URL)
			w := newSenderRegistryWorld(t, "awid=v1; controller=CONTROLLER; registry="+teamURL+";")
			team := NewRegistryResolver(registryRoutingHTTPClient(t, map[string]string{"team.registry.test": c.registry.URL}), w.chain.DeliveryTeamRegistry.DNSResolver)
			routeUntrustedResolverRegistriesToInjectedClient(team)
			if err := team.SetFallbackRegistryURL(teamURL); err != nil {
				t.Fatal(err)
			}
			w.chain.DeliveryTeamRegistry = team
			for _, known := range c.known {
				setCheckpoint(t, w.client.pinStore, known.at, id.stableID, known.head, known.key)
			}
			w.sender.DID, w.sender.StableID, w.sender.Rotation = c.signed, id.stableID, c.announced
			w.sender.Membership.MemberDIDAW = id.stableID
			w.sender.ReceivedAt = "2026-11-01T12:00:00Z" // Before the key was replaced.
			if got := w.normalize(t); got != c.want {
				t.Errorf("%s, want %s", got, c.want)
			}
			if held := checkpointsOf(t, w.client.pinStore)[teamURL][id.stableID]; (held != nil) != (c.want == Verified) {
				t.Errorf("saved for the new registry: %+v", held)
			}
		})
	}
}

// What another check saves meanwhile is not passed over: the state that the
// decision was taken on is the one that is there when it is saved.
func TestACheckpointIsNotSavedOnStatesThatHaveChanged(t *testing.T) {
	id := newCheckpointIdentity(t)
	pins := NewPinStore()
	c := &Client{}
	c.SetPinStore(pins, "")
	setCheckpoint(t, pins, "https://a.registry.test", id.stableID, id.create, id.oldDID)
	elsewhere, err := c.identityCheckpointsElsewhere("https://new.registry.test", id.stableID)
	if err != nil || len(elsewhere) != 1 {
		t.Fatalf("%v, %v", elsewhere, err)
	}
	write := identityCheckpointWrite{RegistryURL: "https://new.registry.test", StableID: id.stableID, Elsewhere: elsewhere,
		Head: &VerifiedLogHead{Seq: 1, EntryHash: id.create.EntryHash, CurrentDIDKey: id.oldDID}}
	setCheckpoint(t, pins, "https://b.registry.test", id.stableID, id.rotate, id.newDID)
	if err := c.saveIdentityCheckpoint(write); err == nil || checkpointsOf(t, pins)[write.RegistryURL] != nil {
		t.Fatalf("saved over a state that another check wrote: %v", err)
	}
	if write.Elsewhere, err = c.identityCheckpointsElsewhere(write.RegistryURL, id.stableID); err != nil {
		t.Fatal(err)
	}
	if err := c.saveIdentityCheckpoint(write); err != nil {
		t.Fatal(err)
	}
}
