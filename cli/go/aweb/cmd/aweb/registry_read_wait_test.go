package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/spf13/cobra"
)

// A seat binding's command reads the registry again after a 429 when its
// starter said how long it runs and the wait leaves time for the rest of it.
// Otherwise it refuses at once.
func TestOnlyASeatBindingsStepWaitsOutTheRegistry(t *testing.T) {
	step := []string{"id", "create", "--local", "--expected-binding-file", "/f"}
	for name, c := range map[string]struct {
		args  []string
		limit string
		hint  string
		calls int32
	}{
		"a step":                          {step, "75000", "0", 2},
		"a wait past the step's limit":    {step, "30000", "45", 1},
		"a wait that leaves it no time":   {step, "75000", "60", 1},
		"a step too short to wait in":     {step, "20000", "0", 1},
		"a step with no limit given":      {step, "", "0", 1},
		"a step whose limit is no number": {step, "soon", "0", 1},
		"another command":                 {[]string{"id", "create", "--local"}, "75000", "0", 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(stepLimitEnvVar, c.limit)
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if calls.Add(1) == 1 {
					w.Header().Set("Retry-After", c.hint)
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
				ctx, cancel := context.WithTimeout(cmd.Context(), 90*time.Second)
				defer cancel()
				registry := awid.NewAWIDRegistryClient(nil, nil)
				if err := registry.TrustRegistryOrigin(server.URL); err != nil {
					return err
				}
				_, _ = registry.ResolveKeyAt(ctx, server.URL, "did:aw:test")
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
