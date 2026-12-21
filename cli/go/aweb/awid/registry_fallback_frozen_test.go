package awid

import (
	"errors"
	"testing"
)

// No fallback can be the frozen registry, whoever sets it (aweb-cli.md §3):
// both resolver setters and the client's refuse it, and keep the policy they
// had; a modern origin is still accepted.
func TestTheFallbackSettersRefuseTheFrozenRegistry(t *testing.T) {
	requireFrozen := func(t *testing.T, err error) {
		t.Helper()
		var frozen *FrozenRegistryError
		if !errors.As(err, &frozen) || frozen.DNSName != "" {
			t.Fatalf("err = %v, want a frozen pin refusal", err)
		}
	}
	for _, origin := range []string{FrozenRegistryOrigin, "https://API.awid.ai/"} {
		resolver := NewRegistryResolver(nil, staticTXTResolver{})
		requireFrozen(t, resolver.SetFallbackRegistryURL(origin))
		requireFrozen(t, resolver.SetIdentityRegistryURL(origin, "home.example"))
		if resolver.fallbackRegistryURL != "" {
			t.Fatalf("a refused origin was kept: %q", resolver.fallbackRegistryURL)
		}
		client := NewAWIDRegistryClient(nil, staticTXTResolver{})
		requireFrozen(t, client.SetFallbackRegistryURL(origin))
		if client.DefaultRegistryURL != "" {
			t.Fatalf("a refused origin became the client's registry: %q", client.DefaultRegistryURL)
		}
	}
	resolver := NewRegistryResolver(nil, staticTXTResolver{})
	if err := resolver.SetFallbackRegistryURL("https://registry.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := resolver.SetIdentityRegistryURL("https://registry.example.com", "home.example"); err != nil {
		t.Fatal(err)
	}
}
