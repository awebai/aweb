package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// registryNaming is a registry in which every address belongs to one key and,
// when set, one stable identity.
type registryNaming struct {
	did      string
	stableID string
}

func (r registryNaming) Resolve(_ context.Context, address string) (*ResolvedIdentity, error) {
	return &ResolvedIdentity{
		DID: r.did, StableID: r.stableID, Address: address,
		Custody: CustodySelf, IdentityScope: IdentityModeGlobal, ResolvedVia: "registry",
	}, nil
}

func (r registryNaming) VerifyStableIdentity(ctx context.Context, address, stableID string) *StableIdentityVerification {
	return historyOf(r.Resolve(ctx, address))(stableID)
}

// registryByAddress is a registry that names a key for each address it holds
// and answers that any other address does not exist.
type registryByAddress map[string]string

func (r registryByAddress) Resolve(_ context.Context, address string) (*ResolvedIdentity, error) {
	did, ok := r[address]
	if !ok {
		return nil, &RegistryError{StatusCode: 404, Detail: "address not found"}
	}
	return &ResolvedIdentity{
		DID: did, Address: address,
		Custody: CustodySelf, IdentityScope: IdentityModeGlobal, ResolvedVia: "registry",
	}, nil
}

// inboxByPin reads the test service's inbox and gives each message, taken as
// signed, the status of its sender's address and pin alone.
func inboxByPin(t *testing.T, c *Client) (*InboxResponse, error) {
	t.Helper()
	var out InboxResponse
	if err := c.Get(context.Background(), "/v1/messages/inbox", &out); err != nil {
		return nil, err
	}
	for i := range out.Messages {
		m := &out.Messages[i]
		m.VerificationStatus, m.IsContact = c.NormalizeSenderTrust(context.Background(), Verified, firstNonEmpty(m.FromAddress, m.FromAlias),
			m.FromDID, m.FromStableID, m.RotationAnnouncement, m.ReplacementAnnouncement, m.IsContact)
	}
	return &out, nil
}

// memberRow is the service's row for an active member with no permanent ID.
func memberRow(teamID, alias, did string) *SenderMembership {
	return &SenderMembership{TeamID: teamID, State: "active", MemberDIDKey: did, MemberAlias: alias}
}

func (r registryByAddress) VerifyStableIdentity(ctx context.Context, address, stableID string) *StableIdentityVerification {
	return historyOf(r.Resolve(ctx, address))(stableID)
}

// registryWithHistory is a resolver of a registry that has the identity which key
// made: its address, its key and its log.
func registryWithHistory(t *testing.T, address string, key ed25519.PrivateKey) (*RegistryResolver, string) {
	t.Helper()
	domain, name, _ := splitRegistryAddress(address)
	did, stableID := ComputeDIDKey(key.Public().(ed25519.PublicKey)), ComputeStableID(key.Public().(ed25519.PublicKey))
	head := signedDidKeyResolution(t, key, &DidKeyResolution{DIDAW: stableID, CurrentDIDKey: did,
		LogHead: &DidKeyEvidence{Seq: 1, Operation: "create", NewDIDKey: did, AuthorizedBy: did, Timestamp: "2026-01-01T00:00:00Z"}}).LogHead
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/namespaces/" + domain + "/addresses/" + name:
			_ = json.NewEncoder(w).Encode(map[string]any{"address_id": "a", "domain": domain, "name": name, "did_aw": stableID, "current_did_key": did, "created_at": "2026-01-01T00:00:00Z"})
		case "/v1/did/" + stableID + "/key":
			_ = json.NewEncoder(w).Encode(map[string]any{"did_aw": stableID, "current_did_key": did, "id_tree": map[string]any{"enrolled": false}, "log_head": head})
		case "/v1/did/" + stableID + "/log":
			_ = json.NewEncoder(w).Encode([]DidKeyEvidence{*head})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	resolver := NewRegistryResolver(server.Client(), staticTXTResolver{})
	routeUntrustedResolverRegistriesToInjectedClient(resolver)
	resolver.registryCache[domain] = cachedValue[DomainAuthority]{value: DomainAuthority{RegistryURL: server.URL}, expiresAt: time.Now().Add(time.Hour)}
	return resolver, stableID
}
