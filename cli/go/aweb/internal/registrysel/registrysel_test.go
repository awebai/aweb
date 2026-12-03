package registrysel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

// records answers each _awid name with its records, and any other name as
// not found.
type records map[string][]string

func (r records) LookupTXT(_ context.Context, name string) ([]string, error) {
	if found, ok := r[name]; ok {
		return found, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func controller(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return awid.ComputeDIDKey(pub)
}

// A domain's registry is the one its own _awid record names, chosen apart
// from the home's pin; a record that names none leaves the pin; the frozen
// registry and a domain with no record are refused.
func TestDomainRegistry(t *testing.T) {
	const pin = "https://registry-pin.example"
	resolver := records{
		"_awid.other.example":   {"awid=v1; controller=" + controller(t) + "; registry=https://registry-b.example;"},
		"_awid.omitted.example": {"awid=v1; controller=" + controller(t) + ";"},
		"_awid.frozen.example":  {"awid=v1; controller=" + controller(t) + "; registry=" + awid.DefaultAWIDRegistryURL + ";"},
	}
	for _, c := range []struct{ domain, want, refusal string }{
		{"other.example", "https://registry-b.example", ""},
		{"omitted.example", pin, ""},
		{"frozen.example", "", "frozen"},
		{"absent.example", "", "no _awid record"},
	} {
		got, err := DomainRegistry(context.Background(), resolver, c.domain, pin)
		if c.refusal != "" {
			if err == nil || !strings.Contains(err.Error(), c.refusal) {
				t.Errorf("%s: %q, %v, want refused as %q", c.domain, got, err, c.refusal)
			}
			continue
		}
		if err != nil || !awid.SameRegistryOrigin(got, c.want) {
			t.Errorf("%s: %q, %v, want %s", c.domain, got, err, c.want)
		}
	}
}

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
