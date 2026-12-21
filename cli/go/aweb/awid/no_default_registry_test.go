package awid

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// The clean client has no registry of its own choosing: the registry comes
// from the organisation's _awid record or the one the person selected, and
// with neither a command refuses before any request (aweb-cli.md §3). These
// tests send nothing anywhere: every client here fails the test on its first
// request.

// frozenOriginForTest is the old product's registry, which the clean client
// never selects on its own.
const frozenOriginForTest = "https://api.awid.ai"

const noRegistryController = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd"

type refuseEveryRequest struct {
	t     *testing.T
	count atomic.Int32
}

func (r *refuseEveryRequest) RoundTrip(req *http.Request) (*http.Response, error) {
	r.count.Add(1)
	r.t.Errorf("a request was sent to %s with no registry selected", req.URL.Redacted())
	return nil, errors.New("no request may be sent")
}

func noRequestClient(t *testing.T) (*RegistryClient, *refuseEveryRequest) {
	t.Helper()
	transport := &refuseEveryRequest{t: t}
	client := NewAWIDRegistryClient(&http.Client{Transport: transport}, staticTXTResolver{})
	return client, transport
}

func requireNoRegistrySelected(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("the request was not refused")
	}
	if !errors.Is(err, ErrNoRegistrySelected) {
		t.Fatalf("err = %v, want ErrNoRegistrySelected", err)
	}
	if strings.Contains(err.Error(), "awid.ai") {
		t.Fatalf("the refusal names the old registry: %v", err)
	}
}

func TestAClientWithNoSelectedRegistryRefusesBeforeAnyRequest(t *testing.T) {
	ctx := context.Background()
	t.Run("resolve key", func(t *testing.T) {
		client, transport := noRequestClient(t)
		_, err := client.ResolveKey(ctx, "did:aw:2CiZ88hVF4JuQim8nnSuyeiV2HF2")
		requireNoRegistrySelected(t, err)
		if transport.count.Load() != 0 {
			t.Fatalf("%d requests sent", transport.count.Load())
		}
	})
	t.Run("read at an empty registry", func(t *testing.T) {
		client, transport := noRequestClient(t)
		_, _, err := client.GetNamespaceAt(ctx, "", "example.com")
		requireNoRegistrySelected(t, err)
		if transport.count.Load() != 0 {
			t.Fatalf("%d requests sent", transport.count.Load())
		}
	})
	t.Run("controller write at an empty registry", func(t *testing.T) {
		client, transport := noRequestClient(t)
		pub, key, err := GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.RegisterNamespaceAt(ctx, "", "example.com", ComputeDIDKey(pub), key)
		requireNoRegistrySelected(t, err)
		if transport.count.Load() != 0 {
			t.Fatalf("%d requests sent", transport.count.Load())
		}
	})
}

func TestADomainWithoutARegistryIsRefusedWithoutAFallback(t *testing.T) {
	ctx := context.Background()
	t.Run("no _awid record", func(t *testing.T) {
		client, transport := noRequestClient(t)
		_, err := client.DiscoverRegistry(ctx, "absent.example.com")
		requireNoRegistrySelected(t, err)
		_, _, err = client.GetNamespace(ctx, "absent.example.com")
		requireNoRegistrySelected(t, err)
		if transport.count.Load() != 0 {
			t.Fatalf("%d requests sent", transport.count.Load())
		}
	})
	t.Run("a record that names no registry", func(t *testing.T) {
		transport := &refuseEveryRequest{t: t}
		client := NewAWIDRegistryClient(&http.Client{Transport: transport}, staticTXTResolver{
			"_awid.beta.example.com": {"awid=v1; controller=" + noRegistryController + ";"},
		})
		_, err := client.DiscoverRegistry(ctx, "beta.example.com")
		requireNoRegistrySelected(t, err)
		if transport.count.Load() != 0 {
			t.Fatalf("%d requests sent", transport.count.Load())
		}
	})
	t.Run("a selected registry stands in", func(t *testing.T) {
		client, _ := noRequestClient(t)
		if err := client.SetFallbackRegistryURL("https://registry.example.com"); err != nil {
			t.Fatal(err)
		}
		got, err := client.DiscoverRegistry(ctx, "absent.example.com")
		if err != nil || got != "https://registry.example.com" {
			t.Fatalf("got %q, %v", got, err)
		}
	})
}

func TestAnAwidRecordWithoutARegistryNamesNone(t *testing.T) {
	var cases []struct {
		Name        string  `json:"name"`
		ControllerD string  `json:"controller_did"`
		RegistryURL *string `json:"registry_url"`
		DNSName     string  `json:"dns_name"`
		DNSValue    string  `json:"dns_value"`
	}
	body, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "docs", "vectors", "dns-txt-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(body, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("no dns-txt cases")
	}
	for _, test := range cases {
		t.Run(test.Name, func(t *testing.T) {
			authority, err := ParseAWIDTXTRecord(test.DNSValue, test.DNSName)
			if err != nil {
				t.Fatal(err)
			}
			want := ""
			if test.RegistryURL != nil {
				want = *test.RegistryURL
			}
			if authority.RegistryURL != want || authority.ControllerDID != test.ControllerD {
				t.Fatalf("authority = %#v, want registry %q", authority, want)
			}
		})
	}
	authority, err := DiscoverAuthoritativeRegistry(context.Background(), staticTXTResolver{}, "absent.example.com")
	if err != nil || authority.RegistryURL != "" || authority.ControllerDID != "" {
		t.Fatalf("no record: authority = %#v, err = %v", authority, err)
	}
}

func TestSenderVerificationWithoutARegistryUsesOnlyASelectedOne(t *testing.T) {
	ctx := context.Background()
	absent := vectorFederationDNS{
		"_awid.absent.example.com": {Outcome: "nxdomain"},
		"_awid.example.com":        {Outcome: "no_awid_record", Records: []string{"site-verification=fixture"}},
	}
	unnamed := vectorFederationDNS{
		"_awid.beta.example.com": {Outcome: "record", Records: []string{"awid=v1; controller=" + noRegistryController + ";"}},
	}
	for name, test := range map[string]struct {
		resolver vectorFederationDNS
		domain   string
	}{
		"no record":          {absent, "absent.example.com"},
		"no registry= field": {unnamed, "beta.example.com"},
	} {
		t.Run(name+" without a selected registry", func(t *testing.T) {
			_, err := discoverFederationRegistry(ctx, test.resolver, test.domain, "example.com", FederationOriginContext{}, "")
			if !IsFederationReason(err, "sender_registry_discovery_failed") {
				t.Fatalf("err = %v", err)
			}
		})
		t.Run(name+" with a selected registry", func(t *testing.T) {
			authority, err := discoverFederationRegistry(ctx, test.resolver, test.domain, "example.com", FederationOriginContext{}, "https://registry.example.com")
			if err != nil || authority.RegistryOrigin != "https://registry.example.com" {
				t.Fatalf("authority = %#v, err = %v", authority, err)
			}
		})
	}
	t.Run("servfail without a selected registry", func(t *testing.T) {
		servfail := vectorFederationDNS{"_awid.servfail.example.com": {Outcome: "servfail"}}
		_, err := discoverFederationRegistry(ctx, servfail, "servfail.example.com", "example.com", FederationOriginContext{}, "")
		if !IsFederationReason(err, "sender_registry_discovery_failed") {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestTheOldRegistryIsNotATrustedOrigin(t *testing.T) {
	t.Setenv("AWID_REGISTRY_URL", "")
	resolver := NewRegistryResolver(nil, staticTXTResolver{})
	if resolver.RegistryOriginTrusted(frozenOriginForTest) {
		t.Fatal("the old registry is trusted without being selected")
	}
}
