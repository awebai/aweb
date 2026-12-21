package awid

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

type recordedHosts struct{ hosts []string }

func (r *recordedHosts) RoundTrip(req *http.Request) (*http.Response, error) {
	r.hosts = append(r.hosts, req.URL.Host)
	return nil, errors.New("no request may complete")
}

// Every registry client of the clean client refuses a domain whose _awid
// record names the frozen registry, before anything is cached or requested
// (aweb-cli.md §3), with no per-site setting; another domain's registry is
// still read.
func TestEveryRegistryClientRefusesARecordNamingTheFrozenRegistry(t *testing.T) {
	hosts := &recordedHosts{}
	newClient := func() *RegistryClient {
		client := NewAWIDRegistryClient(&http.Client{Transport: hosts}, staticTXTResolver{
			"_awid.frozen.example": {"awid=v1; controller=" + noRegistryController + "; registry=" + frozenOriginForTest + ";"},
			"_awid.modern.example": {"awid=v1; controller=" + noRegistryController + "; registry=https://registry.modern.example;"},
		})
		client.Resolver.pinnedHTTPClient = &http.Client{Transport: hosts}
		return client
	}
	requireFrozen := func(t *testing.T, err error) {
		t.Helper()
		var frozen *FrozenRegistryError
		if !errors.As(err, &frozen) || frozen.DNSName != "_awid.frozen.example" {
			t.Fatalf("err = %v, want a frozen-registry refusal naming _awid.frozen.example", err)
		}
	}
	ctx := context.Background()
	client := newClient()
	for range 2 {
		_, err := client.DiscoverRegistry(ctx, "frozen.example")
		requireFrozen(t, err)
	}
	_, err := client.Resolver.ResolveFresh(ctx, "frozen.example/bob")
	requireFrozen(t, err)
	status := NewIDStatusClient(newClient(), nil)
	_, err = status.FetchIDCertificateStatus(ctx, "frozen.example", map[string]any{"certificate_ids": []string{"x"}})
	requireFrozen(t, err)
	if len(hosts.hosts) != 0 {
		t.Fatalf("requests were sent to %v", hosts.hosts)
	}
	if got, err := client.DiscoverRegistry(ctx, "modern.example"); err != nil || got != "https://registry.modern.example" {
		t.Fatalf("modern domain: %q, %v", got, err)
	}
	_, _ = client.Resolver.ResolveFresh(ctx, "modern.example/bob")
	if len(hosts.hosts) == 0 || hosts.hosts[0] != "registry.modern.example" {
		t.Fatalf("the modern registry was not read: %v", hosts.hosts)
	}
}
