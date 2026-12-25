package identityutil

import (
	"slices"
	"strings"

	"github.com/awebai/aw/aweb/awid"
)

func HandleFromAddress(address string) string {
	return awid.HandleFromAddress(address)
}

// MatchesSelf reports whether a participant is this identity: by its permanent
// ID or its key when the participant has either, and by name only for one that
// has neither. An address decides nothing.
func MatchesSelf(alias, stableID, did, selfAlias string, selfDIDs ...string) bool {
	for _, id := range []string{stableID, did} {
		if id = strings.TrimSpace(id); id != "" && slices.ContainsFunc(selfDIDs, func(self string) bool {
			return strings.EqualFold(strings.TrimSpace(self), id)
		}) {
			return true
		}
	}
	if strings.TrimSpace(stableID) != "" || strings.TrimSpace(did) != "" {
		return false
	}
	selfAlias = strings.TrimSpace(selfAlias)
	return selfAlias != "" && strings.EqualFold(strings.TrimSpace(alias), selfAlias)
}
