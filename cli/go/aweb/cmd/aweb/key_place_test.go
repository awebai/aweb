package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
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

// Where Git can't be asked about the folder of something new, nothing is made
// and no registry is asked; what is there goes on.
func TestANewIdentityInARepositoryThatGitCannotKeepItOutOf(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	broken, readOnly := canonicalDir(t), canonicalDir(t)
	writeFileMode(t, filepath.Join(broken, ".git"), "gitdir: nowhere\n", 0o644)
	if out, err := exec.Command("git", "-C", readOnly, "init", "-q").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	info := filepath.Join(readOnly, ".git", "info")
	if err := os.RemoveAll(info); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(info, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(info, 0o700) })
	for _, repository := range []string{broken, readOnly} {
		home := filepath.Join(repository, "keeper")
		for _, args := range [][]string{{"--local"}, {"--no-address", "--registry", "https://registry.invalid"}} {
			var out, errOut bytes.Buffer
			status := runCLI(append([]string{"--identity-home", home, "id", "create"}, args...), &out, &errOut)
			if status == 0 || !strings.Contains(errOut.String(), "Nothing was made. Name a folder outside that repository, or repair it, and run this again") {
				t.Errorf("%v in %s: exit %d, %s%s", args, repository, status, out.String(), errOut.String())
			}
			if _, err := os.Lstat(home); err == nil {
				t.Errorf("%v left something in %s", args, home)
			}
		}
		// An identity that is there writes its next key, and says it.
		key := filepath.Join(home, "signing.key")
		if err := awid.SaveSigningKey(key, newKey(t)); err != nil {
			t.Fatal(err)
		}
		if err := newKeyPlace(home, "signing.key"); err != nil {
			t.Errorf("an identity that is there: %v", err)
		}
	}
}
