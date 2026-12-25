package orgcreate

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

// A key holder is told which client asks it.
func TestARequestToAKeyHolderCarriesTheDefaultUserAgent(t *testing.T) {
	previous := awid.DefaultUserAgent()
	awid.SetDefaultUserAgent("aweb/9.9.9 (test/arch)")
	t.Cleanup(func() { awid.SetDefaultUserAgent(previous) })
	var agent string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agent = r.Header.Get("User-Agent")
		_, _ = w.Write([]byte(`{"domain":"acme.com","controller":"did:key:z","registry":"https://api.awdid.org"}`))
	}))
	defer server.Close()
	if _, err := DescribeHolder(context.Background(), server.URL); err != nil {
		t.Fatal(err)
	}
	if agent != "aweb/9.9.9 (test/arch)" {
		t.Fatalf("User-Agent = %q, want the default", agent)
	}
}
