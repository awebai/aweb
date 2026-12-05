package wake

import (
	"path/filepath"
	"strings"
	"testing"
)

// The worker's per-binding stores are the native ones it is given: delivered
// IDs under the selected wake store's delivered/ directory, one file per full
// binding, never inside an identity home, and the trust pins at the path the
// broker was configured with.
func TestChildBindingsKeepDeliveredIDsInTheWakeStoreAndUseTheGivenPins(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(tempHome(t, "first"), ".aw")
	second := filepath.Join(tempHome(t, "second"), ".aw")
	writeWakeTestTeamState(t, first, "team:x/y")
	writeWakeTestTeamState(t, second, "team:x_y")
	reg, err := Registration{Home: tempHome(t, "session"), Delivery: DeliverySession, ReceiveIdentities: []ReceiveIdentity{
		{IdentityHome: first, Controls: true}, {IdentityHome: second},
	}}.Normalized()
	if err != nil {
		t.Fatal(err)
	}
	pins := filepath.Join(t.TempDir(), "known_agents.yaml")
	child := &ChannelCoreChild{runner: NewChannelCoreRunner(store), reg: reg, cfg: channelCoreChildConfig{PinStorePath: pins}}
	bindings := child.initLine().Bindings
	if len(bindings) != 2 {
		t.Fatalf("bindings %+v", bindings)
	}
	delivered := filepath.Join(store.Dir(), "delivered")
	seen := map[string]bool{}
	for _, b := range bindings {
		if filepath.Dir(b.DeliveryStorePath) != delivered || !strings.HasSuffix(b.DeliveryStorePath, ".json") {
			t.Fatalf("delivered IDs of %s at %s, not in %s", b.IdentityHome, b.DeliveryStorePath, delivered)
		}
		if seen[b.DeliveryStorePath] {
			t.Fatalf("two bindings share the delivered IDs file %s", b.DeliveryStorePath)
		}
		seen[b.DeliveryStorePath] = true
		if b.PinStorePath != pins {
			t.Fatalf("binding %s pins at %q, want %q", b.IdentityHome, b.PinStorePath, pins)
		}
	}
}
