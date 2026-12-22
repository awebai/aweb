package main

import (
	"errors"
	"testing"

	"github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

// The home's pin is the one registry that stands in for a domain whose
// _awid record names none; a pin naming the frozen registry is refused before
// the resolver exists, so nothing can be sent there.
func TestAFrozenPinNeverStandsInForADomain(t *testing.T) {
	client, err := aweb.New("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	for name, address := range map[string]string{"addressless": "", "addressed": "example.com/alice"} {
		t.Run(name, func(t *testing.T) {
			resolver, err := pinnedRegistryResolver(client, registrysel.FrozenOrigin, address)
			var frozen *registrysel.FrozenRegistryError
			if resolver != nil || !errors.As(err, &frozen) {
				t.Fatalf("resolver=%v err=%v, want a frozen-registry refusal", resolver, err)
			}
		})
	}
	resolver, err := pinnedRegistryResolver(client, "https://registry.example.com", "")
	if err != nil || resolver == nil {
		t.Fatalf("a selected registry: resolver=%v err=%v", resolver, err)
	}
}

// aweb verify: a domain whose record names the frozen registry, or none, has
// no route without --registry; --registry fills either and never contradicts
// a named registry.
func TestVerifyRoutesOnlyToANamedOrChosenRegistry(t *testing.T) {
	named := func(registry string) awid.DomainAuthority {
		return awid.DomainAuthority{RegistryURL: registry, DNSName: "_awid.example.com"}
	}
	var frozen *registrysel.FrozenRegistryError
	if got, err := domainRegistry(named(registrysel.FrozenOrigin), ""); !errors.As(err, &frozen) {
		t.Fatalf("frozen record without --registry: %q, %v", got, err)
	}
	if got, err := domainRegistry(named(""), ""); err != nil || got != "" {
		t.Fatalf("record naming none without --registry: %q, %v", got, err)
	}
	for _, record := range []string{"", registrysel.FrozenOrigin} {
		if got, err := domainRegistry(named(record), "https://chosen.example"); err != nil || got != "https://chosen.example" {
			t.Fatalf("record %q with --registry: %q, %v", record, got, err)
		}
	}
	if _, err := domainRegistry(named("https://registry.example.com"), "https://chosen.example"); err == nil {
		t.Fatal("--registry contradicted a named registry")
	}
}
