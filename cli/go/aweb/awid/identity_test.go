package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type staticTXTResolver map[string][]string

func (r staticTXTResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	records, ok := r[name]
	if !ok {
		return nil, &net.DNSError{IsNotFound: true}
	}
	return records, nil
}

func TestDIDKeyResolverValidDID(t *testing.T) {
	t.Parallel()

	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	did := ComputeDIDKey(pub)

	r := &DIDKeyResolver{}
	identity, err := r.Resolve(context.Background(), did)
	if err != nil {
		t.Fatal(err)
	}
	if identity.DID != did {
		t.Fatalf("DID=%q, want %q", identity.DID, did)
	}
	if !identity.PublicKey.Equal(pub) {
		t.Fatal("PublicKey mismatch")
	}
	if identity.ResolvedVia != "did:key" {
		t.Fatalf("ResolvedVia=%q, want did:key", identity.ResolvedVia)
	}
	if identity.Address != "" {
		t.Fatalf("Address should be empty, got %q", identity.Address)
	}
}

func TestDIDKeyResolverInvalidDID(t *testing.T) {
	t.Parallel()

	r := &DIDKeyResolver{}
	_, err := r.Resolve(context.Background(), "not-a-did")
	if err == nil {
		t.Fatal("expected error for invalid DID")
	}
}

func TestDIDKeyResolverRejectsNonDIDKey(t *testing.T) {
	t.Parallel()

	r := &DIDKeyResolver{}
	_, err := r.Resolve(context.Background(), "mycompany/researcher")
	if err == nil {
		t.Fatal("expected error for non-did:key identifier")
	}
}

func TestPinResolverByDID(t *testing.T) {
	t.Parallel()

	ps := NewPinStore()
	did := "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
	ps.StorePin(did, "mycompany/researcher", "@alice", "app.aweb.ai")

	r := &PinResolver{Store: ps}
	identity, err := r.Resolve(context.Background(), did)
	if err != nil {
		t.Fatal(err)
	}
	if identity.DID != did {
		t.Fatalf("DID=%q", identity.DID)
	}
	if identity.Address != "mycompany/researcher" {
		t.Fatalf("Address=%q", identity.Address)
	}
	if identity.ResolvedVia != "pin" {
		t.Fatalf("ResolvedVia=%q", identity.ResolvedVia)
	}
}

func TestPinResolverByAddress(t *testing.T) {
	t.Parallel()

	ps := NewPinStore()
	did := "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
	ps.StorePin(did, "mycompany/researcher", "@alice", "app.aweb.ai")

	r := &PinResolver{Store: ps}
	identity, err := r.Resolve(context.Background(), "mycompany/researcher")
	if err != nil {
		t.Fatal(err)
	}
	if identity.DID != did {
		t.Fatalf("DID=%q", identity.DID)
	}
	if identity.Address != "mycompany/researcher" {
		t.Fatalf("Address=%q", identity.Address)
	}
}

func TestPinResolverByStableAddressReturnsCurrentDIDKey(t *testing.T) {
	t.Parallel()

	ps := NewPinStore()
	stableID := "did:aw:2TdFnyW1MyzkH5x8Q3hM7Pgx98Mn"
	did := "did:key:z6MkpfXL8ijUSkuwevHQhYJaUwoD46EekWmdRc6jX7p5bmEm"
	ps.Pins[stableID] = &Pin{
		Address:  "juan.aweb.ai/randy",
		StableID: stableID,
		DIDKey:   did,
		Server:   "https://api.awid.ai",
	}
	ps.Addresses["juan.aweb.ai/randy"] = stableID

	r := &PinResolver{Store: ps}
	identity, err := r.Resolve(context.Background(), "juan.aweb.ai/randy")
	if err != nil {
		t.Fatal(err)
	}
	if identity.DID != did {
		t.Fatalf("DID=%q, want %q", identity.DID, did)
	}
	if identity.StableID != stableID {
		t.Fatalf("StableID=%q, want %q", identity.StableID, stableID)
	}
}

func TestPinResolverNotFound(t *testing.T) {
	t.Parallel()

	ps := NewPinStore()
	r := &PinResolver{Store: ps}
	_, err := r.Resolve(context.Background(), "unknown/agent")
	if err == nil {
		t.Fatal("expected error for unknown agent")
	}
}

func TestChainResolverDispatchesByFormat(t *testing.T) {
	t.Parallel()

	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	did := ComputeDIDKey(pub)

	// did:key identifier should use DIDKeyResolver.
	cr := &ChainResolver{
		DIDKey: &DIDKeyResolver{},
	}
	identity, err := cr.Resolve(context.Background(), did)
	if err != nil {
		t.Fatal(err)
	}
	if identity.DID != did {
		t.Fatalf("DID=%q", identity.DID)
	}
	if identity.ResolvedVia != "did:key" {
		t.Fatalf("ResolvedVia=%q", identity.ResolvedVia)
	}
}

func TestChainResolverRejectsBareAliasWithoutQualifiedAddress(t *testing.T) {
	t.Parallel()

	cr := &ChainResolver{
		DIDKey:   &DIDKeyResolver{},
		Registry: NewRegistryResolver(nil, staticTXTResolver{}),
	}
	_, err := cr.Resolve(context.Background(), "researcher")
	if err == nil {
		t.Fatal("expected error for bare alias without qualified address")
	}
}

func TestChainResolverNoRegistry(t *testing.T) {
	t.Parallel()

	cr := &ChainResolver{
		DIDKey: &DIDKeyResolver{},
	}
	_, err := cr.Resolve(context.Background(), "researcher")
	if err == nil {
		t.Fatal("expected error when no registry resolver for address")
	}
}

func TestChainResolverFallsBackToPinWhenRegistryAddressMissing(t *testing.T) {
	t.Parallel()

	stableID := "did:aw:2TdFnyW1MyzkH5x8Q3hM7Pgx98Mn"
	did := "did:key:z6MkpfXL8ijUSkuwevHQhYJaUwoD46EekWmdRc6jX7p5bmEm"
	address := "juan.aweb.ai/randy"

	var registryHits atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		registryHits.Add(1)
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"detail": map[string]string{
			"code": "address_not_found", "message": "Address not found",
		}})
	}))
	t.Cleanup(server.Close)

	ps := NewPinStore()
	ps.Pins[stableID] = &Pin{
		Address:  address,
		StableID: stableID,
		DIDKey:   did,
		Server:   server.URL,
	}
	ps.Addresses[address] = stableID

	registry := NewRegistryResolver(server.Client(), staticTXTResolver{})
	routeUntrustedResolverRegistriesToInjectedClient(registry)
	if err := registry.SetFallbackRegistryURL(server.URL); err != nil {
		t.Fatal(err)
	}
	cr := &ChainResolver{
		DIDKey:   &DIDKeyResolver{},
		Registry: registry,
		Pin:      &PinResolver{Store: ps},
	}

	identity, err := cr.Resolve(context.Background(), address)
	if err != nil {
		t.Fatal(err)
	}
	if registryHits.Load() == 0 {
		t.Fatal("registry was not tried before pin fallback")
	}
	if identity.ResolvedVia != ResolvedViaPinAfterRegistryMiss {
		t.Fatalf("ResolvedVia=%q, want %q", identity.ResolvedVia, ResolvedViaPinAfterRegistryMiss)
	}
	if identity.DID != did {
		t.Fatalf("DID=%q, want %q", identity.DID, did)
	}
	if identity.StableID != stableID {
		t.Fatalf("StableID=%q, want %q", identity.StableID, stableID)
	}
}

func TestChainResolverDoesNotFallBackToPinOnRegistryHardError(t *testing.T) {
	t.Parallel()

	address := "juan.aweb.ai/randy"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "registry unavailable", http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)

	ps := NewPinStore()
	ps.StorePin("did:key:z6MkpfXL8ijUSkuwevHQhYJaUwoD46EekWmdRc6jX7p5bmEm", address, "randy", server.URL)
	registry := NewRegistryResolver(server.Client(), staticTXTResolver{})
	routeUntrustedResolverRegistriesToInjectedClient(registry)
	if err := registry.SetFallbackRegistryURL(server.URL); err != nil {
		t.Fatal(err)
	}
	cr := &ChainResolver{
		DIDKey:   &DIDKeyResolver{},
		Registry: registry,
		Pin:      &PinResolver{Store: ps},
	}

	_, err := cr.Resolve(context.Background(), address)
	if err == nil {
		t.Fatal("expected registry hard error")
	}
	apiErr, ok := err.(*APIError)
	if !ok || apiErr.StatusCode != http.StatusInternalServerError {
		t.Fatalf("err=%T %v, want registry 500", err, err)
	}
}

func TestChainResolverDoesNotFallBackToPinOnRegistryUnauthorized(t *testing.T) {
	t.Parallel()

	address := "juan.aweb.ai/randy"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "invalid signature", http.StatusUnauthorized)
	}))
	t.Cleanup(server.Close)

	ps := NewPinStore()
	ps.StorePin("did:key:z6MkpfXL8ijUSkuwevHQhYJaUwoD46EekWmdRc6jX7p5bmEm", address, "randy", server.URL)
	registry := NewRegistryResolver(server.Client(), staticTXTResolver{})
	routeUntrustedResolverRegistriesToInjectedClient(registry)
	if err := registry.SetFallbackRegistryURL(server.URL); err != nil {
		t.Fatal(err)
	}
	cr := &ChainResolver{
		DIDKey:   &DIDKeyResolver{},
		Registry: registry,
		Pin:      &PinResolver{Store: ps},
	}

	_, err := cr.Resolve(context.Background(), address)
	if err == nil {
		t.Fatal("expected registry unauthorized error")
	}
	apiErr, ok := err.(*APIError)
	if !ok || apiErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("err=%T %v, want registry 401", err, err)
	}
}

func TestRegistryResolverResolvesPersistentAddress(t *testing.T) {
	t.Parallel()

	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	did := ComputeDIDKey(pub)
	stableID := ComputeStableID(pub)
	deliveryOrigin := "https://identity.acme.example"

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/namespaces/acme.com/addresses/alice":
			if got := r.Header.Get("Authorization"); got != "" {
				t.Fatalf("Authorization=%q, want unsigned address lookup without configured key", got)
			}
			if got := r.Header.Get("X-AWEB-Timestamp"); got != "" {
				t.Fatalf("X-AWEB-Timestamp=%q, want unset without configured key", got)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"address_id":      "addr-1",
				"domain":          "acme.com",
				"name":            "alice",
				"did_aw":          stableID,
				"current_did_key": did,
				"reachability":    "public",
				"delivery": map[string]any{
					"origin": deliveryOrigin,
					"source": "namespace",
				},
				"created_at": "2026-04-04T00:00:00Z",
			})
		case "/v1/did/" + stableID + "/key":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"did_aw":          stableID,
				"current_did_key": did,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	resolver := NewRegistryResolver(server.Client(), staticTXTResolver{})
	routeUntrustedResolverRegistriesToInjectedClient(resolver)
	resolver.registryCache["acme.com"] = cachedValue[DomainAuthority]{
		value:     DomainAuthority{RegistryURL: server.URL, ControllerDID: did},
		expiresAt: time.Now().Add(time.Minute),
	}
	identity, err := resolver.Resolve(context.Background(), "acme.com/alice")
	if err != nil {
		t.Fatal(err)
	}
	if identity.DID != did {
		t.Fatalf("DID=%q", identity.DID)
	}
	if identity.StableID != stableID {
		t.Fatalf("StableID=%q", identity.StableID)
	}
	if identity.ResolvedVia != "registry" {
		t.Fatalf("ResolvedVia=%q", identity.ResolvedVia)
	}
	if identity.ControllerDID != did {
		t.Fatalf("ControllerDID=%q", identity.ControllerDID)
	}
	if identity.DeliveryOrigin != deliveryOrigin {
		t.Fatalf("DeliveryOrigin=%q, want %q", identity.DeliveryOrigin, deliveryOrigin)
	}
}

func TestRegistryResolverResolveFreshBypassesLocalTeamMemberCache(t *testing.T) {
	t.Parallel()

	oldPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	newPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	oldDID := ComputeDIDKey(oldPub)
	newDID := ComputeDIDKey(newPub)
	requests := 0
	freshNoCache := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/namespaces/acme.com/teams/backend/members/alice" {
			http.NotFound(w, r)
			return
		}
		requests++
		did := oldDID
		if requests > 1 {
			did = newDID
			freshNoCache = r.Header.Get("Cache-Control") == "no-cache"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"team_id": "backend:acme.com", "member_did_key": did, "alias": "alice", "identity_scope": "local",
		})
	}))
	t.Cleanup(server.Close)

	resolver := NewRegistryResolver(server.Client(), staticTXTResolver{})
	routeUntrustedResolverRegistriesToInjectedClient(resolver)
	resolver.registryCache["acme.com"] = cachedValue[DomainAuthority]{
		value: DomainAuthority{RegistryURL: server.URL}, expiresAt: time.Now().Add(time.Minute),
	}
	cached, err := resolver.Resolve(context.Background(), "backend:acme.com/alice")
	if err != nil || cached.DID != oldDID {
		t.Fatalf("cached resolve=%+v err=%v", cached, err)
	}
	again, err := resolver.Resolve(context.Background(), "backend:acme.com/alice")
	if err != nil || again.DID != oldDID || requests != 1 {
		t.Fatalf("second cached resolve=%+v requests=%d err=%v", again, requests, err)
	}
	fresh, err := resolver.ResolveFresh(context.Background(), "backend:acme.com/alice")
	if err != nil || fresh.DID != newDID {
		t.Fatalf("fresh resolve=%+v err=%v", fresh, err)
	}
	if requests != 2 || !freshNoCache {
		t.Fatalf("fresh requests=%d no_cache=%v", requests, freshNoCache)
	}
}

func TestRegistryResolverResolvesGlobalTeamMemberReference(t *testing.T) {
	t.Parallel()

	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	currentPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	memberDIDKey := ComputeDIDKey(pub)
	currentDIDKey := ComputeDIDKey(currentPub)
	stableID := ComputeStableID(pub)
	deliveryOrigin := "https://identity.team-member.example"

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/namespaces/acme.com/teams/backend/members/alice":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"team_id":        "backend:acme.com",
				"certificate_id": "cert-1",
				"member_did_key": memberDIDKey,
				"member_did_aw":  stableID,
				"member_address": "research.org/alice",
				"alias":          "alice",
				"identity_scope": "global",
				"issued_at":      "2026-04-04T00:00:00Z",
			})
		case "/v1/did/" + stableID + "/key":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"did_aw":          stableID,
				"current_did_key": currentDIDKey,
			})
		case "/v1/namespaces/research.org/addresses/alice":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"address_id":      "addr-team-member",
				"domain":          "research.org",
				"name":            "alice",
				"did_aw":          stableID,
				"current_did_key": currentDIDKey,
				"reachability":    "public",
				"created_at":      "2026-04-04T00:00:00Z",
				"delivery": map[string]any{
					"origin": deliveryOrigin,
					"source": "namespace",
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	resolver := NewRegistryResolver(server.Client(), staticTXTResolver{})
	routeUntrustedResolverRegistriesToInjectedClient(resolver)
	resolver.registryCache["acme.com"] = cachedValue[DomainAuthority]{
		value:     DomainAuthority{RegistryURL: server.URL},
		expiresAt: time.Now().Add(time.Minute),
	}
	resolver.registryCache["research.org"] = cachedValue[DomainAuthority]{
		value:     DomainAuthority{RegistryURL: server.URL},
		expiresAt: time.Now().Add(time.Minute),
	}
	identity, err := resolver.Resolve(context.Background(), "backend:acme.com/alice")
	if err != nil {
		t.Fatal(err)
	}
	if identity.DID != currentDIDKey {
		t.Fatalf("DID=%q", identity.DID)
	}
	if identity.StableID != stableID {
		t.Fatalf("StableID=%q", identity.StableID)
	}
	if identity.Address != "research.org/alice" {
		t.Fatalf("Address=%q", identity.Address)
	}
	if identity.Handle != "alice" {
		t.Fatalf("Handle=%q", identity.Handle)
	}
	if identity.IdentityScope != IdentityModeGlobal {
		t.Fatalf("IdentityScope=%q", identity.IdentityScope)
	}
	if identity.ResolvedVia != "registry" {
		t.Fatalf("ResolvedVia=%q", identity.ResolvedVia)
	}
	if identity.DeliveryOrigin != deliveryOrigin {
		t.Fatalf("DeliveryOrigin=%q, want %q", identity.DeliveryOrigin, deliveryOrigin)
	}
}

func TestRegistryResolverResolvesLocalTeamMemberReference(t *testing.T) {
	t.Parallel()

	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	memberDIDKey := ComputeDIDKey(pub)

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/namespaces/acme.com/teams/backend/members/eve":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"team_id":        "backend:acme.com",
				"certificate_id": "cert-eve",
				"member_did_key": memberDIDKey,
				"member_did_aw":  "",
				"member_address": "",
				"alias":          "eve",
				"identity_scope": "local",
				"issued_at":      "2026-04-04T00:00:00Z",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	resolver := NewRegistryResolver(server.Client(), staticTXTResolver{})
	routeUntrustedResolverRegistriesToInjectedClient(resolver)
	resolver.registryCache["acme.com"] = cachedValue[DomainAuthority]{
		value:     DomainAuthority{RegistryURL: server.URL},
		expiresAt: time.Now().Add(time.Minute),
	}
	identity, err := resolver.Resolve(context.Background(), "backend:acme.com/eve")
	if err != nil {
		t.Fatal(err)
	}
	if identity.DID != memberDIDKey {
		t.Fatalf("DID=%q", identity.DID)
	}
	if identity.StableID != "" {
		t.Fatalf("StableID=%q", identity.StableID)
	}
	if identity.Address != "backend:acme.com/eve" {
		t.Fatalf("Address=%q", identity.Address)
	}
	if identity.IdentityScope != IdentityModeLocal {
		t.Fatalf("IdentityScope=%q", identity.IdentityScope)
	}
}

func TestRegistryResolverTeamMemberReferenceNotFound(t *testing.T) {
	t.Parallel()

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	t.Cleanup(server.Close)

	resolver := NewRegistryResolver(server.Client(), staticTXTResolver{})
	resolver.registryCache["acme.com"] = cachedValue[DomainAuthority]{
		value:     DomainAuthority{RegistryURL: server.URL},
		expiresAt: time.Now().Add(time.Minute),
	}
	if _, err := resolver.Resolve(context.Background(), "backend:acme.com/missing"); err == nil {
		t.Fatal("expected error for missing team member reference")
	}
}

func TestRegistryResolverUsesEmbeddedFallbackWhenTXTIsMissing(t *testing.T) {
	t.Parallel()

	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	did := ComputeDIDKey(pub)
	stableID := ComputeStableID(pub)

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/namespaces/probeproj.aweb.local/addresses/alice":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"address_id":      "addr-1",
				"domain":          "probeproj.aweb.local",
				"name":            "alice",
				"did_aw":          stableID,
				"current_did_key": did,
				"reachability":    "nobody",
				"created_at":      "2026-04-04T00:00:00Z",
			})
		case "/v1/did/" + stableID + "/key":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"did_aw":          stableID,
				"current_did_key": did,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	resolver := NewRegistryResolver(server.Client(), staticTXTResolver{})
	routeUntrustedResolverRegistriesToInjectedClient(resolver)
	if err := resolver.SetFallbackRegistryURL(server.URL); err != nil {
		t.Fatal(err)
	}

	identity, err := resolver.Resolve(context.Background(), "probeproj.aweb.local/alice")
	if err != nil {
		t.Fatal(err)
	}
	if identity.RegistryURL != server.URL {
		t.Fatalf("RegistryURL=%q", identity.RegistryURL)
	}
	if identity.DID != did {
		t.Fatalf("DID=%q", identity.DID)
	}
}

func TestRegistryResolverEmbeddedFallbackBypassesDNSForAddress(t *testing.T) {
	t.Parallel()

	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	did := ComputeDIDKey(pub)
	stableID := ComputeStableID(pub)

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/namespaces/example.com/addresses/alice":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"address_id":      "addr-1",
				"domain":          "example.com",
				"name":            "alice",
				"did_aw":          stableID,
				"current_did_key": did,
				"created_at":      "2026-04-04T00:00:00Z",
			})
		case "/v1/did/" + stableID + "/key":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"did_aw":          stableID,
				"current_did_key": did,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	resolver := NewRegistryResolver(server.Client(), staticTXTResolver{})
	routeUntrustedResolverRegistriesToInjectedClient(resolver)
	if err := resolver.SetFallbackRegistryURL(server.URL); err != nil {
		t.Fatal(err)
	}

	identity, err := resolver.Resolve(context.Background(), "example.com/alice")
	if err != nil {
		t.Fatal(err)
	}
	if identity.RegistryURL != server.URL {
		t.Fatalf("RegistryURL=%q", identity.RegistryURL)
	}
	if identity.DID != did {
		t.Fatalf("DID=%q", identity.DID)
	}
}

func TestRegistryResolverRejectsStableDIDFirstContact(t *testing.T) {
	t.Parallel()

	resolver := NewRegistryResolver(http.DefaultClient, staticTXTResolver{})
	_, err := resolver.Resolve(context.Background(), "did:aw:stable")
	if err == nil || !strings.Contains(err.Error(), "bare did:aw first-contact is unsupported") {
		t.Fatalf("err=%v", err)
	}
}

func TestRegistryResolverRejectsKeyDidAWMismatch(t *testing.T) {
	t.Parallel()

	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	did := ComputeDIDKey(pub)
	stableID := ComputeStableID(pub)
	otherStableID := "did:aw:SomeoneElse"

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/namespaces/acme.com/addresses/alice":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"address_id":      "addr-1",
				"domain":          "acme.com",
				"name":            "alice",
				"did_aw":          stableID,
				"current_did_key": did,
				"reachability":    "public",
				"created_at":      "2026-04-04T00:00:00Z",
			})
		case "/v1/did/" + stableID + "/key":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"did_aw":          otherStableID,
				"current_did_key": did,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	resolver := NewRegistryResolver(server.Client(), staticTXTResolver{})
	routeUntrustedResolverRegistriesToInjectedClient(resolver)
	resolver.registryCache["acme.com"] = cachedValue[DomainAuthority]{
		value:     DomainAuthority{RegistryURL: server.URL},
		expiresAt: time.Now().Add(time.Minute),
	}
	_, err = resolver.Resolve(context.Background(), "acme.com/alice")
	if err == nil || !strings.Contains(err.Error(), "key did:aw mismatch") {
		t.Fatalf("err=%v, want key did:aw mismatch", err)
	}
}

func TestChainResolverAddressUsesRegistry(t *testing.T) {
	t.Parallel()

	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	did := ComputeDIDKey(pub)
	stableID := ComputeStableID(pub)

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/namespaces/acme.com/addresses/alice":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"address_id":      "addr-1",
				"domain":          "acme.com",
				"name":            "alice",
				"did_aw":          stableID,
				"current_did_key": did,
				"reachability":    "public",
				"created_at":      "2026-04-04T00:00:00Z",
			})
		case "/v1/did/" + stableID + "/key":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"did_aw":          stableID,
				"current_did_key": did,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	registry := NewRegistryResolver(server.Client(), staticTXTResolver{})
	routeUntrustedResolverRegistriesToInjectedClient(registry)
	registry.registryCache["acme.com"] = cachedValue[DomainAuthority]{
		value:     DomainAuthority{RegistryURL: server.URL},
		expiresAt: time.Now().Add(time.Minute),
	}
	cr := &ChainResolver{
		DIDKey:   &DIDKeyResolver{},
		Registry: registry,
	}
	identity, err := cr.Resolve(context.Background(), "acme.com/alice")
	if err != nil {
		t.Fatal(err)
	}
	if identity.ResolvedVia != "registry" {
		t.Fatalf("ResolvedVia=%q", identity.ResolvedVia)
	}
}

func TestRegistryResolverVerifyStableIdentityRejectsKeyDidAWMismatch(t *testing.T) {
	t.Parallel()

	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	did := ComputeDIDKey(pub)
	stableID := ComputeStableID(pub)

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/namespaces/acme.com/addresses/alice":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"address_id":      "addr-1",
				"domain":          "acme.com",
				"name":            "alice",
				"did_aw":          stableID,
				"current_did_key": did,
				"reachability":    "public",
				"created_at":      "2026-04-04T00:00:00Z",
			})
		case "/v1/did/" + stableID + "/key":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"did_aw":          "did:aw:SomeoneElse",
				"current_did_key": did,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	resolver := NewRegistryResolver(server.Client(), staticTXTResolver{})
	routeUntrustedResolverRegistriesToInjectedClient(resolver)
	resolver.registryCache["acme.com"] = cachedValue[DomainAuthority]{
		value:     DomainAuthority{RegistryURL: server.URL},
		expiresAt: time.Now().Add(time.Minute),
	}

	result := resolver.VerifyStableIdentity(context.Background(), "acme.com/alice", stableID)
	if result == nil || result.Outcome != StableIdentityHardError {
		t.Fatalf("result=%+v, want hard error", result)
	}
	if !strings.Contains(result.Error, "key did:aw mismatch") {
		t.Fatalf("error=%q, want key did:aw mismatch", result.Error)
	}
}

func TestRegistryResolverVerifyStableIdentityWalksFullLogOnFirstContact(t *testing.T) {
	t.Parallel()

	oldPub, oldPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	newPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	oldDID := ComputeDIDKey(oldPub)
	newDID := ComputeDIDKey(newPub)
	stableID := ComputeStableID(oldPub)

	createEntry := signedDidKeyResolution(t, oldPriv, &DidKeyResolution{
		DIDAW:         stableID,
		CurrentDIDKey: oldDID,
		LogHead: &DidKeyEvidence{
			Seq:          1,
			Operation:    "create",
			NewDIDKey:    oldDID,
			AuthorizedBy: oldDID,
			Timestamp:    "2026-04-09T00:00:00Z",
		},
	}).LogHead
	prevHash := createEntry.EntryHash
	rotateEntry := signedDidKeyResolution(t, oldPriv, &DidKeyResolution{
		DIDAW:         stableID,
		CurrentDIDKey: newDID,
		LogHead: &DidKeyEvidence{
			Seq:            2,
			Operation:      "rotate_key",
			PreviousDIDKey: &oldDID,
			NewDIDKey:      newDID,
			PrevEntryHash:  &prevHash,
			AuthorizedBy:   oldDID,
			Timestamp:      "2026-04-10T00:00:00Z",
		},
	}).LogHead

	var logCalls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/namespaces/acme.com/addresses/alice":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"address_id":      "addr-1",
				"domain":          "acme.com",
				"name":            "alice",
				"did_aw":          stableID,
				"current_did_key": newDID,
				"reachability":    "public",
				"created_at":      "2026-04-04T00:00:00Z",
			})
		case "/v1/did/" + stableID + "/key":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"did_aw":          stableID,
				"current_did_key": newDID,
				"log_head":        rotateEntry,
			})
		case "/v1/did/" + stableID + "/log":
			logCalls.Add(1)
			_ = json.NewEncoder(w).Encode([]DidKeyEvidence{*createEntry, *rotateEntry})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	resolver := NewRegistryResolver(server.Client(), staticTXTResolver{})
	routeUntrustedResolverRegistriesToInjectedClient(resolver)
	resolver.registryCache["acme.com"] = cachedValue[DomainAuthority]{
		value:     DomainAuthority{RegistryURL: server.URL},
		expiresAt: time.Now().Add(time.Minute),
	}

	result := resolver.VerifyStableIdentity(context.Background(), "acme.com/alice", stableID)
	if result == nil || result.Outcome != StableIdentityVerified {
		t.Fatalf("result=%+v, want verified", result)
	}
	if result.CurrentDIDKey != newDID {
		t.Fatalf("current_did_key=%q", result.CurrentDIDKey)
	}
	if logCalls.Load() != 1 {
		t.Fatalf("log_calls=%d, want 1", logCalls.Load())
	}

	result = resolver.VerifyStableIdentity(context.Background(), "acme.com/alice", stableID)
	if result == nil || result.Outcome != StableIdentityVerified {
		t.Fatalf("second result=%+v, want verified", result)
	}
	if logCalls.Load() != 1 {
		t.Fatalf("second log_calls=%d, want cached head reuse", logCalls.Load())
	}
}

func TestRegistryResolverRefreshesCachedKeyForExpectedSignedMessageKey(t *testing.T) {
	t.Parallel()

	oldPub, oldPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	newPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	oldDID := ComputeDIDKey(oldPub)
	newDID := ComputeDIDKey(newPub)
	stableID := ComputeStableID(oldPub)
	createEntry := signedDidKeyResolution(t, oldPriv, &DidKeyResolution{
		DIDAW: stableID, CurrentDIDKey: oldDID,
		LogHead: &DidKeyEvidence{Seq: 1, Operation: "create", NewDIDKey: oldDID, AuthorizedBy: oldDID, Timestamp: "2026-04-09T00:00:00Z"},
	}).LogHead
	prevHash := createEntry.EntryHash
	rotateEntry := signedDidKeyResolution(t, oldPriv, &DidKeyResolution{
		DIDAW: stableID, CurrentDIDKey: newDID,
		LogHead: &DidKeyEvidence{Seq: 2, Operation: "rotate_key", PreviousDIDKey: &oldDID, NewDIDKey: newDID, PrevEntryHash: &prevHash, AuthorizedBy: oldDID, Timestamp: "2026-04-10T00:00:00Z"},
	}).LogHead

	var keyCalls atomic.Int32
	var refreshBypassedCache atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/namespaces/acme.com/addresses/alice":
			_ = json.NewEncoder(w).Encode(map[string]any{"address_id": "addr-1", "domain": "acme.com", "name": "alice", "did_aw": stableID, "current_did_key": newDID, "created_at": "2026-04-04T00:00:00Z"})
		case "/v1/did/" + stableID + "/key":
			if keyCalls.Add(1) == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{"did_aw": stableID, "current_did_key": oldDID, "id_tree": map[string]any{"enrolled": false}, "log_head": createEntry})
			} else {
				refreshBypassedCache.Store(r.Header.Get("Cache-Control") == "no-cache")
				_ = json.NewEncoder(w).Encode(map[string]any{"did_aw": stableID, "current_did_key": newDID, "id_tree": map[string]any{"enrolled": false}, "log_head": rotateEntry})
			}
		case "/v1/did/" + stableID + "/log":
			_ = json.NewEncoder(w).Encode([]DidKeyEvidence{*createEntry})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	resolver := NewRegistryResolver(server.Client(), staticTXTResolver{})
	routeUntrustedResolverRegistriesToInjectedClient(resolver)
	resolver.registryCache["acme.com"] = cachedValue[DomainAuthority]{value: DomainAuthority{RegistryURL: server.URL}, expiresAt: time.Now().Add(time.Minute)}

	initial := resolver.VerifyStableIdentity(context.Background(), "acme.com/alice", stableID)
	if initial == nil || initial.Outcome != StableIdentityVerified || initial.CurrentDIDKey != oldDID {
		t.Fatalf("initial=%+v", initial)
	}
	refreshed := resolver.VerifyStableIdentityCurrent(context.Background(), "acme.com/alice", stableID, newDID)
	if refreshed == nil || refreshed.Outcome != StableIdentityVerified || refreshed.CurrentDIDKey != newDID {
		t.Fatalf("refreshed=%+v", refreshed)
	}
	if keyCalls.Load() != 2 {
		t.Fatalf("key calls=%d, want cached read plus one forced refresh", keyCalls.Load())
	}
	if !refreshBypassedCache.Load() {
		t.Fatal("forced key refresh did not send Cache-Control: no-cache")
	}
}

func TestRegistryResolverReportsStaleCacheWhenExpectedKeyRefreshFails(t *testing.T) {
	t.Parallel()

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	newPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	oldDID := ComputeDIDKey(pub)
	newDID := ComputeDIDKey(newPub)
	stableID := ComputeStableID(pub)
	createEntry := signedDidKeyResolution(t, priv, &DidKeyResolution{
		DIDAW: stableID, CurrentDIDKey: oldDID,
		LogHead: &DidKeyEvidence{Seq: 1, Operation: "create", NewDIDKey: oldDID, AuthorizedBy: oldDID, Timestamp: "2026-04-09T00:00:00Z"},
	}).LogHead
	var keyCalls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/namespaces/acme.com/addresses/alice":
			_ = json.NewEncoder(w).Encode(map[string]any{"address_id": "addr-1", "domain": "acme.com", "name": "alice", "did_aw": stableID, "current_did_key": oldDID, "created_at": "2026-04-04T00:00:00Z"})
		case "/v1/did/" + stableID + "/key":
			if keyCalls.Add(1) > 1 {
				http.Error(w, "registry unavailable during refresh", http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"did_aw": stableID, "current_did_key": oldDID, "id_tree": map[string]any{"enrolled": false}, "log_head": createEntry})
		case "/v1/did/" + stableID + "/log":
			_ = json.NewEncoder(w).Encode([]DidKeyEvidence{*createEntry})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	resolver := NewRegistryResolver(server.Client(), staticTXTResolver{})
	routeUntrustedResolverRegistriesToInjectedClient(resolver)
	resolver.registryCache["acme.com"] = cachedValue[DomainAuthority]{value: DomainAuthority{RegistryURL: server.URL}, expiresAt: time.Now().Add(time.Minute)}
	_ = resolver.VerifyStableIdentity(context.Background(), "acme.com/alice", stableID)

	result := resolver.VerifyStableIdentityCurrent(context.Background(), "acme.com/alice", stableID, newDID)
	if result == nil || result.Outcome != StableIdentityStaleCache || !strings.Contains(result.Error, "503") {
		t.Fatalf("result=%+v, want stale cache refresh failure", result)
	}
}

// Each read of a verification can fail, and the result carries that failure as
// an error, so that a caller tells a rate limit from an identity that is not
// there.
func TestStableIdentityVerificationCarriesTheReadThatFailed(t *testing.T) {
	t.Parallel()

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	didKey, stableID := ComputeDIDKey(pub), ComputeStableID(pub)
	entry := signedDidKeyResolution(t, priv, &DidKeyResolution{
		DIDAW: stableID, CurrentDIDKey: didKey,
		LogHead: &DidKeyEvidence{Seq: 1, Operation: "create", NewDIDKey: didKey, AuthorizedBy: didKey, Timestamp: "2026-04-09T00:00:00Z"},
	}).LogHead
	const (
		address = "/v1/namespaces/acme.com/addresses/alice"
		another = "another than the registry's"
	)
	keyPath, logPath := "/v1/did/"+stableID+"/key", "/v1/did/"+stableID+"/log"
	for name, c := range map[string]struct {
		fails     string // the path whose read fails
		read      int32  // from which read on
		addressed string // the did:aw of the address's first answer
		expected  string // the did:key that the caller expects
		status    int
		outcome   StableIdentityOutcome
	}{
		"the address":                  {address, 1, stableID, "", http.StatusNotFound, StableIdentityDegraded},
		"the address, read again":      {address, 2, another, "", http.StatusTooManyRequests, StableIdentityStaleCache},
		"the current key":              {keyPath, 1, stableID, "", http.StatusTooManyRequests, StableIdentityDegraded},
		"the current key, read again":  {keyPath, 2, stableID, another, http.StatusTooManyRequests, StableIdentityStaleCache},
		"the log":                      {logPath, 1, stableID, "", http.StatusTooManyRequests, StableIdentityDegraded},
		"no read":                      {"", 1, stableID, "", 0, StableIdentityVerified},
		"no read, of another identity": {"", 1, another, "", 0, StableIdentityHardError},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var reads atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == c.fails && reads.Add(1) >= c.read {
					http.Error(w, "refused", c.status)
					return
				}
				switch r.URL.Path {
				case address:
					_ = json.NewEncoder(w).Encode(map[string]any{"address_id": "addr-1", "domain": "acme.com", "name": "alice", "did_aw": c.addressed, "current_did_key": didKey, "created_at": "2026-04-04T00:00:00Z"})
				case keyPath:
					_ = json.NewEncoder(w).Encode(map[string]any{"did_aw": stableID, "current_did_key": didKey, "id_tree": map[string]any{"enrolled": false}, "log_head": entry})
				case logPath:
					_ = json.NewEncoder(w).Encode([]DidKeyEvidence{*entry})
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(server.Close)
			resolver := NewRegistryResolver(server.Client(), staticTXTResolver{})
			routeUntrustedResolverRegistriesToInjectedClient(resolver)
			resolver.registryCache["acme.com"] = cachedValue[DomainAuthority]{value: DomainAuthority{RegistryURL: server.URL}, expiresAt: time.Now().Add(time.Minute)}

			result := resolver.VerifyStableIdentityCurrent(context.Background(), "acme.com/alice", stableID, c.expected)
			if result.Outcome != c.outcome {
				t.Fatalf("result=%+v, want %s", result, c.outcome)
			}
			if c.fails == "" {
				if result.ReadError != nil {
					t.Fatalf("no read failed, and the result carries %v", result.ReadError)
				}
				return
			}
			if status, _ := HTTPStatusCode(result.ReadError); status != c.status || result.ReadError.Error() != result.Error {
				t.Fatalf("result=%+v, want the read that failed with %d", result, c.status)
			}
		})
	}
}

func TestRegistryResolverVerifyStableIdentityWalksFullLogRejectsTailMismatch(t *testing.T) {
	t.Parallel()

	oldPub, oldPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keyPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	logPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	oldDID := ComputeDIDKey(oldPub)
	keyDID := ComputeDIDKey(keyPub)
	logDID := ComputeDIDKey(logPub)
	stableID := ComputeStableID(oldPub)

	createEntry := signedDidKeyResolution(t, oldPriv, &DidKeyResolution{
		DIDAW:         stableID,
		CurrentDIDKey: oldDID,
		LogHead: &DidKeyEvidence{
			Seq:          1,
			Operation:    "create",
			NewDIDKey:    oldDID,
			AuthorizedBy: oldDID,
			Timestamp:    "2026-04-09T00:00:00Z",
		},
	}).LogHead
	prevHash := createEntry.EntryHash
	rotateEntry := signedDidKeyResolution(t, oldPriv, &DidKeyResolution{
		DIDAW:         stableID,
		CurrentDIDKey: logDID,
		LogHead: &DidKeyEvidence{
			Seq:            2,
			Operation:      "rotate_key",
			PreviousDIDKey: &oldDID,
			NewDIDKey:      logDID,
			PrevEntryHash:  &prevHash,
			AuthorizedBy:   oldDID,
			Timestamp:      "2026-04-10T00:00:00Z",
		},
	}).LogHead

	var logCalls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/namespaces/acme.com/addresses/alice":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"address_id":      "addr-1",
				"domain":          "acme.com",
				"name":            "alice",
				"did_aw":          stableID,
				"current_did_key": keyDID,
				"reachability":    "public",
				"created_at":      "2026-04-04T00:00:00Z",
			})
		case "/v1/did/" + stableID + "/key":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"did_aw":          stableID,
				"current_did_key": keyDID,
				"log_head":        rotateEntry,
			})
		case "/v1/did/" + stableID + "/log":
			logCalls.Add(1)
			_ = json.NewEncoder(w).Encode([]DidKeyEvidence{*createEntry, *rotateEntry})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	resolver := NewRegistryResolver(server.Client(), staticTXTResolver{})
	routeUntrustedResolverRegistriesToInjectedClient(resolver)
	resolver.registryCache["acme.com"] = cachedValue[DomainAuthority]{
		value:     DomainAuthority{RegistryURL: server.URL},
		expiresAt: time.Now().Add(time.Minute),
	}

	result := resolver.VerifyStableIdentity(context.Background(), "acme.com/alice", stableID)
	if result == nil || result.Outcome != StableIdentityHardError {
		t.Fatalf("result=%+v, want hard error", result)
	}
	if !strings.Contains(result.Error, "audit log current did:key mismatch") {
		t.Fatalf("error=%q", result.Error)
	}
	if logCalls.Load() != 1 {
		t.Fatalf("log_calls=%d, want 1", logCalls.Load())
	}
}

func TestLegacyLifetimeConversionIsSeparateFromCanonicalScopeNormalization(t *testing.T) {
	t.Parallel()

	if got := NormalizeIdentityScope("persistent"); got != "persistent" {
		t.Fatalf("canonical normalization accepted legacy lifetime: %q", got)
	}
	if got := NormalizeIdentityScope("ephemeral"); got != "ephemeral" {
		t.Fatalf("canonical normalization accepted legacy lifetime: %q", got)
	}
	if got := IdentityScopeFromLegacyLifetime("persistent"); got != IdentityModeGlobal {
		t.Fatalf("legacy persistent scope=%q", got)
	}
	if got := IdentityScopeFromLegacyLifetime("ephemeral"); got != IdentityModeLocal {
		t.Fatalf("legacy ephemeral scope=%q", got)
	}
}
