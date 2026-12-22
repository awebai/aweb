package awid

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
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
