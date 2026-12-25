package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// Two processes meet an identity for the first time at the same moment, each at
// another registry, and save into one trust store. One home is saved, whichever
// it is, and the other process is refused.
func TestTwoProcessesSaveOneHomeOfAnIdentity(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	const id, key = "did:aw:2njSCtV3NqDdo7RkDphVrSLzmbZH", "did:key:z6Mks3e5U8apRpvF9c8mpPGZ3TQyeG2gXpv4qcbF8DvnVSpB"
	home := func(registry string) string {
		return "pins: {}\naddresses: {}\nreceived_identity_heads:\n  " + registry + ":\n    " + id +
			": {Seq: 1, EntryHash: " + strings.Repeat("a", 64) + ", StateHash: \"\", CurrentDIDKey: \"" + key + "\", FetchedAt: \"2026-12-25T00:00:00Z\"}\n"
	}
	registries := []string{"https://a.registry.test", "https://t.registry.test"}
	for range 5 {
		path := filepath.Join(canonicalDir(t), "known_agents.yaml")
		runs := make([]awebRun, len(registries))
		var both sync.WaitGroup
		for i, registry := range registries {
			input, err := json.Marshal(pinStoreCASRequest{ExpectedYAML: "pins: {}\naddresses: {}\n", DesiredYAML: home(registry)})
			if err != nil {
				t.Fatal(err)
			}
			both.Go(func() {
				runs[i] = runAwebWithInput(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil, string(input), "id", "pin-store", "compare-and-set", "--path", path)
			})
		}
		both.Wait()
		if (runs[0].exit == 0) == (runs[1].exit == 0) {
			t.Fatalf("exits %d and %d: %s %s", runs[0].exit, runs[1].exit, runs[0].stderr, runs[1].stderr)
		}
		saved, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := awid.ParsePinStore(saved); err != nil || strings.Count(string(saved), id) != 1 {
			t.Fatalf("the store: %v\n%s", err, saved)
		}
	}
}
