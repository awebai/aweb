// Package childenv is the environment the standing client gives the node
// processes it runs: the channel on stdio and the wake worker.
package childenv

import (
	"slices"
	"strings"
)

// frozenSelectors are the frozen client's environment selectors. channel-core
// reads some of them (AWID_REGISTRY_URL before the identity's registry,
// AWEB_IDENTITY_HOME, AW_BIN), so node never inherits them.
var frozenSelectors = []string{"AWEB_URL", "AWID_REGISTRY_URL", "AWEB_IDENTITY_HOME", "AW_BIN", "AW_WAKE_STATE_DIR"}

// WithoutFrozenSelectors is the environment node runs with: the inherited one,
// without the frozen selectors.
func WithoutFrozenSelectors(inherited []string) []string {
	out := make([]string, 0, len(inherited))
	for _, entry := range inherited {
		name, _, _ := strings.Cut(entry, "=")
		if slices.Contains(frozenSelectors, name) {
			continue
		}
		out = append(out, entry)
	}
	return out
}
