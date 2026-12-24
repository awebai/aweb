//go:build darwin || linux

package wakeservice

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestTheUnitFindsTheHarnessesTheInstallFound: the service runs a harness's
// own commands for the machine's owner, and finds them on the unit's PATH.
// The unit's PATH has the directory of each harness the install finds, and
// the install names each one it does not, since the service will not find
// it either.
func TestTheUnitFindsTheHarnessesTheInstallFound(t *testing.T) {
	harnesses, elsewhere := t.TempDir(), t.TempDir()
	for _, path := range []string{filepath.Join(harnesses, "standin-codex"), filepath.Join(elsewhere, "standin-pi")} {
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// One harness is nowhere; another is on the machine, and not on the
	// install's PATH. The names are no real harness's, which this machine
	// may have.
	t.Setenv("PATH", harnesses)
	service := Service{
		Host:      Host{GOOS: "linux", UID: os.Getuid(), User: "agent", Home: t.TempDir()},
		Program:   []string{"/opt/aweb/bin/aweb", "wake", "run"},
		Harnesses: []string{"standin-claude", "standin-codex", "standin-pi"},
	}
	unit, err := service.unit()
	if err != nil {
		t.Fatal(err)
	}
	want := `Environment="PATH=/opt/aweb/bin:` + harnesses + `:` + strings.Join(fallbackPath, ":") + `"`
	if !strings.Contains(unit, want+"\n") {
		t.Fatalf("the unit is\n%s\nwant its PATH to be %s", unit, want)
	}
	const warning = "standin-claude and standin-pi are not on PATH, so the wake service will not find them, and neither can be signed in from your page on this machine: install them, then rerun."
	said := service.warnings(context.Background())
	found := false
	for _, line := range said {
		found = found || line == warning
		if line != warning && strings.Contains(line, "standin-codex") {
			t.Fatalf("the install warns of a harness it found: %q", line)
		}
	}
	if !found {
		t.Fatalf("the install said %q, want %q", said, warning)
	}
	// With every harness found it says nothing of them.
	t.Setenv("PATH", harnesses+":"+elsewhere)
	service.Harnesses = []string{"standin-codex", "standin-pi"}
	for _, line := range service.warnings(context.Background()) {
		if strings.Contains(line, "signed in") {
			t.Fatalf("with every harness found the install said %q", line)
		}
	}
}
