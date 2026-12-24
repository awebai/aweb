//go:build unix

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
	"github.com/awebai/aw/aweb/internal/wake"
)

// nodeAt writes an admissible node at dir/bin/node, making dir.
func nodeAt(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return frameworktest.Node(t, dir)
}

// linkTo makes link point at target, creating link's directory.
func linkTo(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

// The wake service pins the node path that survives an upgrade of Node
// (aweb-aeih), by the framework's one rule for a node path written into
// something that outlives the process (framework/lib/stable-node.mjs):
// Homebrew's opt link when it is this node, else the first node on PATH,
// outside a versioned keg, that is this node, else the real path.
func TestTheWakeServicePinsTheNodeThatSurvivesAnUpgrade(t *testing.T) {
	t.Run("Homebrew: the opt link of the keg", func(t *testing.T) {
		prefix := frameworktest.Dir(t)
		real := nodeAt(t, filepath.Join(prefix, "Cellar", "node", "26.14.0"))
		linkTo(t, "../Cellar/node/26.14.0", filepath.Join(prefix, "opt", "node"))
		linkTo(t, "../Cellar/node/26.14.0/bin/node", filepath.Join(prefix, "bin", "node"))
		envPath := filepath.Join(prefix, "Cellar", "node", "26.14.0", "bin") + ":" + filepath.Join(prefix, "bin")
		if got, want := stableNodePath(real, envPath), filepath.Join(prefix, "opt", "node", "bin", "node"); got != want {
			t.Fatalf("pinned %s, want %s", got, want)
		}
	})
	t.Run("a link on PATH that resolves to this node", func(t *testing.T) {
		dir := frameworktest.Dir(t)
		real := nodeAt(t, filepath.Join(dir, "versions", "22.13.0"))
		linkTo(t, real, filepath.Join(dir, "stable", "node"))
		if got, want := stableNodePath(real, filepath.Join(dir, "stable")), filepath.Join(dir, "stable", "node"); got != want {
			t.Fatalf("pinned %s, want %s", got, want)
		}
	})
	t.Run("nvm: a versioned directory on PATH, which is the real path", func(t *testing.T) {
		dir := frameworktest.Dir(t)
		real := nodeAt(t, filepath.Join(dir, ".nvm", "versions", "node", "v22.13.0"))
		if got := stableNodePath(real, filepath.Dir(real)); got != real {
			t.Fatalf("pinned %s, want the real path %s", got, real)
		}
	})
}

// A node path that goes away with the shell that found it, as fnm's
// per-shell link directory does, or that lives in a temporary directory,
// would stop the service sooner than the real path would: install refuses
// it, naming what to do (aweb-aeih).
func TestTheWakeServiceRefusesANodeThatGoesAwayWithItsShell(t *testing.T) {
	// The check reads the path only; a home outside every temporary
	// directory, as a person's is.
	home := "/home/person"
	for _, pinned := range []string{
		filepath.Join(home, ".local", "state", "fnm_multishells", "123_456", "bin", "node"),
		filepath.Join(os.TempDir(), "fnm_multishells", "123_456", "bin", "node"),
		"/tmp/node-v22.13.0/bin/node",
	} {
		err := nodeStays(pinned)
		var not *refusal
		if !errors.As(err, &not) || not.code != wake.CodeServicePath || !strings.Contains(not.message, pinned) || !strings.Contains(not.message, "first on PATH") {
			t.Fatalf("%s: %v", pinned, err)
		}
	}
	for _, pinned := range []string{"/opt/homebrew/opt/node/bin/node", "/opt/homebrew/bin/node", "/usr/local/bin/node", filepath.Join(home, ".nvm", "versions", "node", "v22.13.0", "bin", "node")} {
		if err := nodeStays(pinned); err != nil {
			t.Fatalf("%s: %v", pinned, err)
		}
	}
}

// The unit carries the pinned path, not the one it resolves to today, so an
// upgrade that moves the link keeps the unit running (aweb-aeih).
func TestTheWakeServiceUnitCarriesThePinnedNode(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	bin, framework := releaseLayout(t, ctx, "/usr/bin/false")
	pinned := filepath.Join(frameworktest.Dir(t), "bin", "node")
	linkTo(t, framework.Node, pinned)
	framework.Node = pinned
	service, err := wakeServiceOf(bin, framework)
	if err != nil {
		t.Fatal(err)
	}
	if got := service.Program[len(service.Program)-1]; got != pinned {
		t.Fatalf("the unit's --framework-node is %s, want the pinned %s (program %q)", got, pinned, service.Program)
	}
}
