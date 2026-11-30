package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Without a standing home there is nothing to deliver to: refused before node
// is started.
func TestChannelStdioRefusesWithoutAStandingHome(t *testing.T) {
	w := newWakeWorld(t)
	r := w.run("", "channel", "stdio", "--identity-home", w.frozenHome("frozen-seat"))
	if r.exit == 0 || r.stdout == "" && r.stderr == "" {
		t.Fatalf("a frozen home was accepted: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
	}
	if strings.Contains(r.stderr, "[aweb-channel]") {
		t.Fatalf("node ran for a refused home: %q", r.stderr)
	}
}

// The channel's stores live at aweb's own config location, keyed by home:
// never in the standing home, whose table names every file it may hold, and
// never under ~/.config/aw.
func TestChannelStdioInitKeepsItsStoresInAwebsConfig(t *testing.T) {
	init, err := channelStdioInit("/u/home", "/seats/one", "/bin/aweb")
	if err != nil {
		t.Fatal(err)
	}
	if init.IdentityHome != "/seats/one" || init.AwCommand != "/bin/aweb" {
		t.Fatalf("init %+v", init)
	}
	if init.PinStorePath != filepath.Join("/u/home", ".config", "aweb-standing", "known_agents.yaml") {
		t.Fatalf("pin store %s", init.PinStorePath)
	}
	for _, path := range []string{init.DeliveryStorePath, init.UndeliveredLogPath} {
		if !strings.HasPrefix(path, filepath.Join("/u/home", ".config", "aweb-standing", "channel")+string(filepath.Separator)) || strings.HasPrefix(path, "/seats/one") {
			t.Fatalf("store %s is outside aweb's channel directory", path)
		}
	}
	other, _ := channelStdioInit("/u/home", "/seats/two", "/bin/aweb")
	if other.DeliveryStorePath == init.DeliveryStorePath {
		t.Fatalf("two homes share a delivery store: %s", init.DeliveryStorePath)
	}
}

// The embedded bundle runs under node with the init aweb passes, and fails
// closed on a standing home with no service binding, writing nothing into
// the home or the frozen client's config.
func TestChannelStdioRunsTheEmbeddedBundleAndFailsClosed(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Fatal("node is required for the channel stdio bundle")
	}
	w := newWakeWorld(t)
	seat := w.verifiedHome("seat")
	before := homeEntries(t, seat)
	r := w.run("", "channel", "stdio", "--identity-home", seat)
	// channel-core's own config resolution refuses a home with no service
	// binding (workspace.yaml).
	if r.exit == 0 || !strings.Contains(r.stderr, "[aweb-channel] fatal") || !strings.Contains(r.stderr, "not initialized") {
		t.Fatalf("the bundle did not run and fail closed: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
	}
	if after := homeEntries(t, seat); !slices.Equal(before, after) {
		t.Fatalf("the standing home was written: %v -> %v", before, after)
	}
	if _, err := os.Stat(filepath.Join(w.home, ".config", "aw")); !os.IsNotExist(err) {
		t.Fatalf("the frozen client's config was touched: %v", err)
	}
}

func homeEntries(t *testing.T, root string) []string {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}
