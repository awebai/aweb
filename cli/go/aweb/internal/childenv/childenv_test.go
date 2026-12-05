package childenv

import (
	"slices"
	"testing"
)

// node never inherits the frozen client's selectors; everything else passes.
func TestWithoutFrozenSelectorsDropsTheFrozenSelectors(t *testing.T) {
	inherited := []string{"PATH=/bin", "HOME=/u", "AWEB_URL=https://frozen", "AWID_REGISTRY_URL=https://frozen", "AWEB_IDENTITY_HOME=/u/.aw", "AW_BIN=/bin/aw", "AW_WAKE_STATE_DIR=/u/wake", "AWEB_CHANNEL_DEBUG=1"}
	got := WithoutFrozenSelectors(inherited)
	want := []string{"PATH=/bin", "HOME=/u", "AWEB_CHANNEL_DEBUG=1"}
	if !slices.Equal(got, want) {
		t.Fatalf("child environment %v, want %v", got, want)
	}
}
