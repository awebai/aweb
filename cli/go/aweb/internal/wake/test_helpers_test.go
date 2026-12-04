package wake

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func at(seconds int) time.Time {
	return time.Unix(int64(seconds), 0).UTC()
}

func (l *logCapture) all() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// testPinStore is a trust pin store of the test's own, so no worker reads or
// writes a pin store outside the test.
func testPinStore(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "known_agents.yaml")
}

// deliveredIDsPath is the delivered IDs file the worker is given for the
// registration's first receive binding.
func deliveredIDsPath(t *testing.T, store *Store, reg Registration) string {
	t.Helper()
	bindings := reg.ReceiveBindings()
	if len(bindings) == 0 {
		t.Fatal("the registration has no receive binding")
	}
	return NewChannelCoreRunner(store).deliveryStorePath(bindings[0].IdentityHome, bindings[0].TeamID)
}
