package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/userstate"
)

// A folder that the person named, and that no repository is around, is theirs
// to keep out of Git: they are told. aweb looks after every other place itself.
func TestAPersonIsToldThatTheirFolderHoldsAKey(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	state, err := userstate.Dir()
	if err != nil {
		t.Fatal(err)
	}
	named, repo := filepath.Join(canonicalDir(t), "keeper"), canonicalDir(t)
	if out, err := exec.Command("git", "-C", repo, "init", "-q").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	for dir, told := range map[string]bool{
		named:                                          true,
		filepath.Join(repo, "keeper"):                  false,
		filepath.Join(state, "machine"):                false,
		filepath.Join(named, permanentGrantDir):        false,
		filepath.Join(named, standinghome.SeatDirName): false,
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		sayHoldsKey(&out, dir)
		if got := out.String(); told != strings.HasPrefix(got, dir+" holds a private key") || !told && got != "" {
			t.Errorf("%s: %q", dir, got)
		}
	}
}
