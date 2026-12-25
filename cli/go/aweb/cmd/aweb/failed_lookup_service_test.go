package main

import (
	"context"
	"crypto/ed25519"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// failingRecord is a DNS that cannot look up the _awid record of one domain.
type failingRecord struct {
	awid.TXTResolver
	domain string
}

func (r failingRecord) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if strings.TrimSuffix(name, ".") == awid.AWIDTXTName(r.domain) {
		return nil, &net.DNSError{Name: name, Err: "i/o timeout", IsTimeout: true}
	}
	return r.TXTResolver.LookupTXT(ctx, name)
}

// Over two real registries: a domain lives at one, and the reader's still holds
// an address of it, of somebody who has it no longer. While the domain's record
// cannot be looked up, that holder is not confirmed and no send goes to them.
func TestAHolderFromBeforeIsNobodyWhileTheLookupFails(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	w := newCrossIssuerWorld(t, ctx)
	ids := map[string]string{}
	keys := map[string]ed25519.PrivateKey{}
	for _, at := range []string{w.teamRegistry, w.idRegistry} {
		registry := w.registryClient(t, at)
		if at == w.teamRegistry {
			if _, err := registry.RegisterNamespaceAt(ctx, at, w.idDomain, didOf(w.idNamespaceKey), w.idNamespaceKey); err != nil {
				t.Fatalf("the domain at the reader's registry: %v", err)
			}
		}
		key := newKey(t)
		id := awid.ComputeStableID(key.Public().(ed25519.PublicKey))
		if _, err := registry.RegisterIdentity(ctx, at, didOf(key), id, key); err != nil {
			t.Fatal(err)
		}
		if _, err := registry.RegisterAddressAt(ctx, at, w.idDomain, "yara", id, didOf(key), w.idNamespaceKey); err != nil {
			t.Fatal(err)
		}
		ids[at], keys[at] = id, key
	}
	address := w.idDomain + "/yara"
	before, now := w.teamRegistry, w.idRegistry
	reader := func(dns awid.TXTResolver) (*awid.Client, *awid.RegistryResolver, *awid.PinStore) {
		t.Helper()
		resolver := awid.NewRegistryResolver(w.stack.RegistryHTTPClient(t), dns)
		for _, origin := range []string{before, now} {
			if err := resolver.TrustRegistryOrigin(origin); err != nil {
				t.Fatal(err)
			}
		}
		if err := resolver.SetIdentityRegistryURL(before, w.teamDomain); err != nil {
			t.Fatal(err)
		}
		client, err := awid.New(w.stack.ServerURL)
		if err != nil {
			t.Fatal(err)
		}
		pins := awid.NewPinStore()
		client.SetPinStore(pins, "")
		client.SetResolver(resolver)
		return client, resolver, pins
	}
	for _, c := range []struct {
		dns    string
		holder string
		want   awid.VerificationStatus
	}{
		{"works", now, awid.Verified}, {"works", before, awid.IdentityMismatch},
		{"fails", now, awid.VerificationStale}, {"fails", before, awid.VerificationStale},
	} {
		dns := w.stack.TXTResolver()
		if c.dns == "fails" {
			dns = failingRecord{dns, w.idDomain}
		}
		client, resolver, pins := reader(dns)
		who := map[string]string{now: "the holder", before: "the holder from before"}[c.holder]
		status, _ := client.NormalizeSenderTrust(ctx, awid.Verified, address, didOf(keys[c.holder]), ids[c.holder], nil, nil, nil)
		if status != c.want || (len(pins.Pins) != 0) != (c.want == awid.Verified) {
			t.Errorf("the lookup %s, %s: %s, stored %v; want %s", c.dns, who, status, pins.Pins, c.want)
		}
		to, err := resolver.Resolve(ctx, address)
		if c.dns == "fails" && err == nil || c.dns == "works" && (err != nil || to.StableID != ids[now]) {
			t.Errorf("the lookup %s: a send goes to %+v, %v", c.dns, to, err)
		}
	}
}
