//go:build !windows

package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"syscall"
	"testing"

	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

const killInsideKeyWriteEnv = "AWEB_TEST_KILL_INSIDE_KEY_WRITE"

// TestKillInsideKeyWriteHelper is not a test: run by
// TestIDCreateResumesAfterAKillInsideTheKeyWrite as a separate process, it
// writes a key through the shared atomic writer with the options awid's
// exclusive key write uses (awid/keys.go:362-363), and is killed with SIGKILL
// after the staging file is synced and before it is linked into place.
func TestKillInsideKeyWriteHelper(t *testing.T) {
	path := os.Getenv(killInsideKeyWriteEnv)
	if path == "" {
		return
	}
	_ = (atomicfile.Options{Mode: 0o600, ParentMode: 0o700, Exclusive: true, BeforeCommit: func() {
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		select {}
	}}).Write(path, []byte("-----BEGIN ED25519 PRIVATE KEY-----\n"))
	t.Fatal("the helper outlived its kill")
}

// A process killed inside the key write leaves the writer's staging file and
// no key. The home still resolves, and the creation resumes: nothing can
// have been registered, so it installs a key and completes.
func TestIDCreateResumesAfterAKillInsideTheKeyWrite(t *testing.T) {
	root := filepath.Join(canonicalDir(t), "killed")
	if err := standinghome.WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	state, err := json.Marshal(map[string]any{"version": 1, "registry_url": ""})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, standinghome.CreateAttemptFile), state, 0o600); err != nil {
		t.Fatal(err)
	}

	helper := exec.Command(os.Args[0], "-test.run=^TestKillInsideKeyWriteHelper$")
	helper.Env = append(os.Environ(), killInsideKeyWriteEnv+"="+filepath.Join(root, "signing.key"))
	err = helper.Run()
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("the helper must die by SIGKILL inside the write, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "signing.key")); !os.IsNotExist(err) {
		t.Fatalf("a kill before the link leaves no key: %v", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	leftover := ""
	for _, entry := range entries {
		if regexp.MustCompile(`^\.tmp\.`).MatchString(entry.Name()) {
			leftover = entry.Name()
		}
	}
	if leftover == "" {
		t.Fatalf("the kill must leave the writer's staging file, found %v", entries)
	}

	result, err := executeUnaddressedCreate(context.Background(), resolvedHome(t, root), unaddressedCreate{})
	if err != nil {
		t.Fatalf("resume after the kill: %v", err)
	}
	if result["status"] != "resumed" || result["did_key"] == "" {
		t.Fatalf("result %v", result)
	}
	if _, err := os.Stat(filepath.Join(root, "identity.yaml")); err != nil {
		t.Fatalf("the resumed creation completes: %v", err)
	}
	// Create removes the writer's staging leftovers first, under the home
	// lock (B9 §3.1).
	if _, err := os.Lstat(filepath.Join(root, leftover)); !os.IsNotExist(err) {
		t.Fatalf("the staging leftover %s must be removed by the resumed creation: %v", leftover, err)
	}
}
