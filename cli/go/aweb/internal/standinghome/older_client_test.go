package standinghome

import (
	"maps"
	"testing"

	"github.com/awebai/aw/aweb/internal/olderclient"
)

// The machine's home and a seat's home are standing homes.
func TestAnOlderClientAcceptsTheNamesOfAHome(t *testing.T) {
	names := maps.Clone(entries)
	// This client keeps it beside the home. It is in entries only for a home
	// where an unreleased build left it, and goes with MoveBeside.
	delete(names, ActServiceFile)
	// An older client must refuse a program's seat: it does not know what the
	// seat may not do (program.go).
	delete(names, ProgramFile)
	olderclient.CheckNames(t, "standing home", names)
	olderclient.CheckNames(t, "grant seat's home", seatEntries)
	olderclient.CheckKeys(t, GrantRegistryFile, grantRegistry{})
	olderclient.CheckKeys(t, MachineStatementFile, MachineStatement{})
}
