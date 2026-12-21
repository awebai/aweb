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

var errRefusedForTest = errors.New("refused origin")

// A resolver's RefuseOrigin refuses a registry a foreign domain's record
// names before anything is cached or requested, here and in the resolvers
// derived from it; another domain's registry is still read.
func TestARefusedOriginIsNeverRequestedOrCached(t *testing.T) {
	hosts := &recordedHosts{}
	resolver := NewRegistryResolver(&http.Client{Transport: hosts}, staticTXTResolver{
		"_awid.refused.example": {"awid=v1; controller=" + noRegistryController + "; registry=https://refused.example;"},
		"_awid.allowed.example": {"awid=v1; controller=" + noRegistryController + "; registry=https://allowed.example;"},
	})
	resolver.pinnedHTTPClient = &http.Client{Transport: hosts}
	if err := resolver.SetIdentityRegistryURL("https://home.example", "home.example"); err != nil {
		t.Fatal(err)
	}
	var names []string
	resolver.RefuseOrigin = func(origin, authorityName string) error {
		if origin == "https://refused.example" {
			names = append(names, authorityName)
			return errRefusedForTest
		}
		return nil
	}
	for range 2 {
		if _, err := resolver.ResolveFresh(context.Background(), "refused.example/bob"); !errors.Is(err, errRefusedForTest) {
			t.Fatalf("err = %v, want the refusal", err)
		}
	}
	if len(names) != 2 || names[0] != "_awid.refused.example" {
		t.Fatalf("refusals = %v, want two (nothing cached), naming _awid.refused.example", names)
	}
	if len(hosts.hosts) != 0 {
		t.Fatalf("requests were sent to %v", hosts.hosts)
	}
	derived := NewRegistryResolver(&http.Client{Transport: hosts}, resolver.DNSResolver)
	derived.inheritRegistryPolicy(resolver)
	if _, err := derived.ResolveFresh(context.Background(), "refused.example/bob"); !errors.Is(err, errRefusedForTest) {
		t.Fatalf("derived resolver: err = %v, want the refusal", err)
	}
	_, _ = resolver.ResolveFresh(context.Background(), "allowed.example/bob")
	if len(hosts.hosts) == 0 || hosts.hosts[0] != "allowed.example" {
		t.Fatalf("the allowed registry was not read: %v", hosts.hosts)
	}
}
