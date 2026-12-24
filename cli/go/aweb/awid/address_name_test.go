package awid

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"strings"
	"testing"
)

func TestAddressNameRule(t *testing.T) {
	for _, name := range []string{"b", "0-bob_1", strings.Repeat("b", 64)} {
		if err := RequireAddressName(name); err != nil {
			t.Errorf("%q refused: %v", name, err)
		}
	}
	for _, name := range []string{"", "Bob", "a.b", "a/b", "_bob", "-bob", "a b", "bob\n", "bоb", strings.Repeat("b", 65)} {
		if RequireAddressName(name) == nil {
			t.Errorf("%q accepted", name)
		}
	}
}

func TestRegisterAddressRefusesTheNameBeforeItAsks(t *testing.T) {
	transport := &refuseEveryRequest{t: t}
	client := NewAWIDRegistryClient(&http.Client{Transport: transport}, nil)
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.RegisterAddressAt(context.Background(), "https://registry.example.com", "acme.com", "Bob", "did:aw:x", "did:key:x", key)
	if err == nil || !strings.Contains(err.Error(), "invalid address name") {
		t.Fatalf("err = %v", err)
	}
	if sent := transport.count.Load(); sent != 0 {
		t.Fatalf("%d requests sent for a name no registry takes", sent)
	}
}
