package awid

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

// A lookup that its caller cancelled says nothing of the domain; and a record
// that DNS gave and that cannot be used is not a lookup that failed.
func TestWhatIsKeptAndSaidOfALookup(t *testing.T) {
	dns := &registryTXTResolver{lookups: map[string]registryTXTLookup{}}
	r := NewRegistryResolver(nil, dns)
	look := func(answer registryTXTLookup) error {
		dns.lookups["_awid.acme.com"] = answer
		_, err := r.discoverAuthority(context.Background(), "acme.com")
		return err
	}
	if err := look(registryTXTLookup{err: context.Canceled}); !errors.Is(err, context.Canceled) || r.failedLookup("acme.com") != nil {
		t.Fatalf("a cancelled lookup: %v, kept %v", err, r.failedLookup("acme.com"))
	}
	if err := look(registryTXTLookup{err: &net.DNSError{Err: "i/o timeout", IsTimeout: true}}); errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "could not be looked up in DNS (") || !strings.Contains(err.Error(), "i/o timeout") {
		t.Fatalf("a timeout after it: %v", err)
	}
	first := r.failedLookup("acme.com")
	if err := look(registryTXTLookup{err: &net.DNSError{Err: "server misbehaving", IsTemporary: true}}); !strings.Contains(err.Error(), "server misbehaving") || r.failedLookup("acme.com") != first {
		t.Fatalf("the next failure: %v, kept %v", err, r.failedLookup("acme.com"))
	}
	r.noteLookup("acme.com", nil)
	if err := look(registryTXTLookup{records: []string{"awid=v2; controller=x;"}}); err == nil || !strings.Contains(err.Error(), "the DNS record that names the registry of acme.com cannot be used (") {
		t.Fatalf("a record that cannot be used: %v", err)
	}
}
