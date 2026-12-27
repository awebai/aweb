package awconfig

import (
	"maps"
	"slices"
	"testing"

	"github.com/awebai/aw/aweb/internal/olderclient"
)

// A client refuses a workspace.yaml that holds a key outside its two sets.
func TestAnOlderClientReadsAWorkspace(t *testing.T) {
	olderclient.CheckMembers(t, "workspace.yaml", slices.Collect(maps.Keys(canonicalWorkspaceYAMLKeys)))
	olderclient.CheckMembers(t, "workspace.yaml memberships", slices.Collect(maps.Keys(canonicalMembershipYAMLKeys)))
}
