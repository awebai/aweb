//go:build unix

// Package frameworktest writes bound frameworks for tests that run the real
// proof (docs/design/aweb-cli.md section 2.8.1): a link-free bundle under a
// directory chain the ownership rule admits, the binding of its digest, and a
// host interpreter stand-in that runs the host's own node.
package frameworktest

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/frameworkbundle"
)

// Dir is a fresh directory, by its canonical path, under the user's cache
// directory. The ownership rule refuses a sticky, world-writable controlling
// directory such as /tmp, where t.TempDir often lives.
func Dir(t *testing.T) string {
	t.Helper()
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(cache, "aweb-framework-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("remove %s: %v", dir, err)
		}
	})
	canonical, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return canonical
}

// Write writes a bound framework under a fresh Dir, whose launcher is
// Launcher(oats).
func Write(t *testing.T, oats string) frameworkbundle.Framework {
	t.Helper()
	return WriteLauncher(t, Dir(t), Launcher(t, oats))
}

// Launcher is a launcher that hands each command, with its stdin and output,
// to the executable oats, so a test's OATS stand-in answers the session
// surface through the real launcher path.
func Launcher(t *testing.T, oats string) string {
	t.Helper()
	quoted, err := json.Marshal(oats)
	if err != nil {
		t.Fatal(err)
	}
	return "const { spawnSync } = require(\"node:child_process\");\n" +
		"const answer = spawnSync(" + string(quoted) + ", process.argv.slice(2), { stdio: \"inherit\" });\n" +
		"process.exit(answer.status ?? 1);\n"
}

// WriteLauncher writes dir/framework with launcher as its only file, binds
// its digest, and pins dir/bin/node, which runs the host's node.
func WriteLauncher(t *testing.T, dir, launcher string) frameworkbundle.Framework {
	t.Helper()
	root := filepath.Join(dir, "framework")
	mkdir(t, root)
	path := filepath.Join(root, frameworkbundle.LauncherName)
	write(t, path, launcher, 0o755)
	digest, err := frameworkbundle.Digest(root)
	if err != nil {
		t.Fatal(err)
	}
	return frameworkbundle.Framework{
		Binding:  Binding(digest),
		Launcher: path,
		Node:     Node(t, dir),
	}
}

// Node writes dir/bin/node, an admissible interpreter path that executes the
// host's node by its real path.
func Node(t *testing.T, dir string) string {
	t.Helper()
	found, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("the host has no node: %v", err)
	}
	real, err := filepath.EvalSymlinks(found)
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	mkdir(t, bin)
	path := filepath.Join(bin, "node")
	write(t, path, "#!/bin/sh\nexec '"+strings.ReplaceAll(real, "'", `'\''`)+"' \"$@\"\n", 0o755)
	return path
}

func mkdir(t *testing.T, path string) {
	t.Helper()
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}
