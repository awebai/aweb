package registrysel

import (
	"strings"
	"testing"

	"github.com/awebai/aw/awid"
)

// Client is the one registry client for a standing identity: it refuses the
// frozen registry and trusts the pin it was given.
func TestClientTrustsThePinAndRefusesTheFrozenRegistry(t *testing.T) {
	if _, err := Client(&awid.NetTXTResolver{}, awid.DefaultAWIDRegistryURL); err == nil || !strings.Contains(err.Error(), "frozen") {
		t.Fatalf("a frozen pin: want a frozen refusal, got %v", err)
	}
	pin := "https://registry.pinned.test"
	client, err := Client(&awid.NetTXTResolver{}, pin)
	if err != nil {
		t.Fatal(err)
	}
	if !client.Resolver.RegistryOriginTrusted(pin) {
		t.Fatal("the client must trust its pin")
	}
	if client.Resolver.RegistryOriginTrusted("https://registry.other.test") {
		t.Fatal("the client must not trust another registry")
	}
}
