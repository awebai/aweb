package standinghome

import (
	"testing"

	"github.com/awebai/aw/aweb/internal/olderclient"
)

// The machine's home and a seat's home are standing homes.
func TestAnOlderClientAcceptsTheNamesOfAHome(t *testing.T) {
	olderclient.CheckNames(t, "standing home", entries)
	olderclient.CheckNames(t, "grant seat's home", seatEntries)
	olderclient.CheckKeys(t, GrantRegistryFile, grantRegistry{})
	olderclient.CheckKeys(t, MachineStatementFile, MachineStatement{})
}
