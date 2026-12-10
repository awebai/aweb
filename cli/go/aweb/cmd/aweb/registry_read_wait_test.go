package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/awebai/aw/aweb/awid"
	"github.com/spf13/cobra"
)

// A seat binding's command reads the registry again after a 429; the same
// command run for anything else does not.
func TestOnlyASeatBindingsCommandWaitsOutTheRegistry(t *testing.T) {
	for name, c := range map[string]struct {
		args  []string
		calls int32
	}{
		"a seat binding's create": {[]string{"id", "create", "--local", "--expected-binding-file", "/f"}, 2},
		"another create":          {[]string{"id", "create", "--local"}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if calls.Add(1) == 1 {
					w.Header().Set("Retry-After", "0")
					w.WriteHeader(http.StatusTooManyRequests)
					return
				}
				_, _ = io.WriteString(w, `{"did_aw":"did:aw:test","current_did_key":"did:key:test"}`)
			}))
			t.Cleanup(server.Close)

			root := newRootCommand(io.Discard, io.Discard)
			command, _, err := root.Find(c.args)
			if err != nil {
				t.Fatal(err)
			}
			command.RunE = func(cmd *cobra.Command, _ []string) error {
				registry := awid.NewAWIDRegistryClient(nil, nil)
				if err := registry.TrustRegistryOrigin(server.URL); err != nil {
					return err
				}
				_, _ = registry.ResolveKeyAt(cmd.Context(), server.URL, "did:aw:test")
				return nil
			}
			root.SetArgs(c.args)
			if err := root.Execute(); err != nil {
				t.Fatal(err)
			}
			if calls.Load() != c.calls {
				t.Fatalf("calls=%d, want %d", calls.Load(), c.calls)
			}
		})
	}
}
