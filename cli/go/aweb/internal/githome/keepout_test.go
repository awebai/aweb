package githome

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/userstate"
)

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.test"}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
	return string(out)
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// key keeps path out and then writes it, as the one writer of keys does.
func key(t *testing.T, path string) {
	t.Helper()
	if err := KeepKeyOut(path); err != nil {
		t.Fatal(err)
	}
	write(t, path, "a key\n")
}

func TestARepositoryTakesNoKeyThatIsWrittenInIt(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	repo := filepath.Join(t.TempDir(), "with [odd] name*")
	write(t, filepath.Join(repo, "theirs.txt"), "oats\n")
	git(t, repo, "init", "-q")
	exclude := filepath.Join(repo, ".git", "info", "exclude")
	write(t, exclude, "mine")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(repo, link); err != nil {
		t.Fatal(err)
	}
	encryption := filepath.Join("encryption-keys", "sha256-"+strings.Repeat("a", 64)+".x25519.key")
	key(t, filepath.Join(repo, "homes", "an agent [1]", "signing.key"))
	write(t, filepath.Join(repo, "homes", "an agent [1]", "identity.yaml"), "did: x\n")
	key(t, filepath.Join(repo, "homes", "an agent [1]", encryption))
	key(t, filepath.Join(link, "through", "a", "link", "signing.key"))
	key(t, filepath.Join(repo, "signing.key"))
	held, _ := os.ReadFile(exclude)
	key(t, filepath.Join(repo, "homes", "an agent [1]", "signing.key"))
	if again, _ := os.ReadFile(exclude); string(again) != string(held) || !strings.HasPrefix(string(held), "mine\n/") {
		t.Fatalf("what is excluded: %q, then %q", held, again)
	}
	git(t, repo, "add", "-A")
	if staged := git(t, repo, "diff", "--cached", "--name-only"); staged != "theirs.txt\n" {
		t.Fatalf("a commit of everything takes %q; excluded: %s", staged, held)
	}
	if entries, _ := os.ReadDir(filepath.Join(repo, "homes", "an agent [1]")); len(entries) != 3 {
		t.Fatalf("something was written into the home: %v", entries)
	}
}

// Where Git takes the key all the same, or cannot say, that is the answer.
func TestAKeyThatCannotBeKeptOutIsSaid(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	repo := t.TempDir()
	git(t, repo, "init", "-q")
	write(t, filepath.Join(repo, ".gitignore"), "!/home/\n!*.key\n")
	if err := KeepKeyOut(filepath.Join(repo, "home", "signing.key")); err == nil || !strings.Contains(err.Error(), "has Git take it in all the same") {
		t.Fatalf("a repository that takes keys: %v", err)
	}
	broken := t.TempDir()
	write(t, filepath.Join(broken, ".git"), "gitdir: nowhere\n")
	if err := KeepKeyOut(filepath.Join(broken, "signing.key")); err == nil {
		t.Fatal("a repository that cannot be read")
	}
}

func TestTheStateOfAUserIgnoresItself(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	state, err := userstate.Dir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(home, "elsewhere", "signing.key")
	key(t, outside)
	if _, err := os.Lstat(filepath.Join(state, ".gitignore")); err == nil {
		t.Fatal("a key elsewhere touched the user's state")
	}
	key(t, filepath.Join(state, "machine", "signing.key"))
	key(t, filepath.Join(state, "humans", "p", "signing.key"))
	// The person keeps their home directory in Git, from now on.
	if err := os.Remove(outside); err != nil {
		t.Fatal(err)
	}
	git(t, home, "init", "-q")
	write(t, filepath.Join(home, ".zshrc"), "")
	git(t, home, "add", "-A")
	if staged := git(t, home, "diff", "--cached", "--name-only"); staged != ".zshrc\n" {
		t.Fatalf("a commit of everything takes %q", staged)
	}
	// What a person wrote there stays.
	write(t, filepath.Join(state, ".gitignore"), "logs\n")
	key(t, filepath.Join(state, "humans", "q", "signing.key"))
	if held, _ := os.ReadFile(filepath.Join(state, ".gitignore")); string(held) != "logs\n" {
		t.Fatalf("their own rule became %q", held)
	}
}

func TestOnlyAPlaceForSomethingNewIsRefused(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	warned, before := []string{}, Warn
	Warn = func(message string) { warned = append(warned, message) }
	defer func() { Warn = before }()
	broken := t.TempDir()
	write(t, filepath.Join(broken, ".git"), "gitdir: nowhere\n")
	path := filepath.Join(broken, "home", "signing.key")
	err := NewKeyPlace(path)
	if err == nil || !strings.Contains(err.Error(), "Nothing was made. Name a folder outside that repository, or repair it") {
		t.Fatalf("a new place in a repository that Git can't read: %v", err)
	}
	if _, err := os.Lstat(filepath.Dir(path)); err == nil {
		t.Fatal("the refusal left something")
	}
	// A key that is written in any case is written, and it is said.
	if WriteKey(path); len(warned) != 1 || !strings.Contains(warned[0], "Don't commit that folder") {
		t.Fatalf("warned %q", warned)
	}
	// What is there already is not refused.
	write(t, path, "a key\n")
	if err := NewKeyPlace(path); err != nil {
		t.Fatal(err)
	}
	// Nor one that Git tracks: its place is ignored from now on.
	repo := t.TempDir()
	git(t, repo, "init", "-q")
	tracked := filepath.Join(repo, "home", "signing.key")
	write(t, tracked, "a key\n")
	git(t, repo, "add", "-A")
	git(t, repo, "commit", "-qm", "all")
	if WriteKey(tracked); len(warned) != 1 {
		t.Fatalf("a key that Git tracks: %q", warned)
	}
}

// An agent's home and the user's own state say themselves what Git is not to
// take: neither a broken repository nor a read-only one is asked.
func TestWhatAwebIgnoresItselfAsksNoRepository(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	state, err := userstate.Dir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(home, ".git"), "gitdir: nowhere\n")
	agent := filepath.Join(home, "org", "agents", "dev", "instances", "dev-1")
	write(t, filepath.Join(agent, ".gitignore"), "!*.key\n/.aweb-standing-seat/\n/.aweb-permanent-grant/\n*.key\n")
	t.Setenv("PATH", "") // No Git to ask.
	for _, path := range []string{
		filepath.Join(state, "machine", "signing.key"), filepath.Join(agent, ".aweb-standing-seat", "signing.key"),
		filepath.Join(agent, ".aweb-standing-seat", "encryption-keys", "sha256-a.x25519.key"), filepath.Join(agent, ".aweb-permanent-grant", "grant-signing.key"),
	} {
		if !ownRuleNames(path) && path != filepath.Join(state, "machine", "signing.key") {
			t.Errorf("%s is not known to stay out", path)
		}
		if err := NewKeyPlace(path); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
	for _, path := range []string{filepath.Join(agent, "notes", "x.key"), filepath.Join(home, "org", "signing.key")} {
		if ownRuleNames(path) {
			t.Errorf("%s is said to stay out", path)
		}
	}
	write(t, filepath.Join(agent, ".gitignore"), "/.aweb-standing-seat/\n!/.aweb-standing-seat/\n")
	if ownRuleNames(filepath.Join(agent, ".aweb-standing-seat", "signing.key")) {
		t.Error("a rule that is taken back counts")
	}
}
