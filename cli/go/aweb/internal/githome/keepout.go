package githome

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/internal/userstate"
)

// KeepKeyOut keeps Git from taking the private key that is about to be written
// at path. In a repository that does not ignore it, the key's directory goes
// into that repository's info/exclude, which is this computer's alone; a key at
// the repository's top goes there by its own name. Below this user's own state
// (~/.config/aw) the state ignores itself as well, for a repository that is
// made around it later. Nothing is ever written into the key's directory: an
// identity home is closed, and a released client refuses one that holds a name
// it does not know.
//
// The error is that Git would take the key all the same, or cannot say. Only a
// place for something new is refused for it (NewKeyPlace). Whoever writes a key
// goes on, and says so (Warn): a registry may have the key already, and what
// exists has to go on working.
func KeepKeyOut(path string) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	var ignored error
	if state, err := userstate.Dir(); err == nil && Within(state, path) {
		ignored = IgnoreState(state)
	}
	if ignored != nil || !ownRuleNames(path) {
		return errors.Join(ignored, excludeInRepository(path))
	}
	return nil
}

// ownRuleNames reports whether a .gitignore above path keeps it out by one of
// the rules that aweb writes: * in the user's state, and the directories of keys
// in an agent's home (framework/lib/keys-in-git.mjs). That holds whatever the
// repository's state is, so Git is not asked.
func ownRuleNames(path string) bool {
	for below, dir := path, filepath.Dir(path); below != dir; below, dir = dir, filepath.Dir(dir) {
		rules, err := os.ReadFile(filepath.Join(dir, ".gitignore"))
		if err != nil {
			continue
		}
		out := false
		for _, line := range strings.Split(string(rules), "\n") {
			switch line = strings.TrimSuffix(line, "\r"); {
			case line == "*" || line == "/"+filepath.Base(below)+"/" && below != path:
				out = true
			case strings.HasPrefix(line, "!"):
				out = false
			}
		}
		if out {
			return true
		}
	}
	return false
}

// NewKeyPlace refuses path as the place of a new identity's key where Git
// would take it, or cannot say. It is asked before the first request to a
// registry or a service. A key that is there already is no new one.
func NewKeyPlace(path string) error {
	if _, err := os.Lstat(path); err == nil {
		return nil
	}
	err := KeepKeyOut(path)
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s would hold a private key, and aweb can't keep it out of Git's commits there: %w. Nothing was made. Name a folder outside that repository, or repair it, and run this again", filepath.Dir(path), err)
}

// Warn is told of each key that is written though Git could not be kept from
// taking it. A command points it at its person.
var Warn = func(message string) { fmt.Fprintln(os.Stderr, message) }

// WriteKey is KeepKeyOut for whoever writes the key at path in any case.
func WriteKey(path string) {
	if err := KeepKeyOut(path); err != nil {
		Warn(fmt.Sprintf("The private key in %s could not be kept out of Git's commits: %v. Don't commit that folder.", filepath.Dir(path), err))
	}
}

// IgnoreState has the directory of this user's state ignore all that is in it.
// One that is not there, or says something of its own, is left as it is.
func IgnoreState(state string) error {
	file, err := os.OpenFile(filepath.Join(state, ".gitignore"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) || errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = file.WriteString("# aweb keeps the keys it writes out of your commits.\n*\n")
	return errors.Join(err, file.Close())
}

// Tracked is each file below the directory dir that Git tracks, by its path
// from dir.
func Tracked(dir string) ([]string, error) {
	real, err := existing(dir)
	if err != nil || !hasRepository(real) {
		return nil, err
	}
	listed, err := gitIn(dir, "ls-files", "-z", "--", ".")
	if err != nil {
		return nil, err
	}
	return strings.FieldsFunc(string(listed), func(r rune) bool { return r == 0 }), nil
}

// InRepository reports whether path is in the working tree of a repository.
func InRepository(path string) bool {
	dir, err := existing(filepath.Dir(path))
	return err == nil && hasRepository(dir)
}

func excludeInRepository(path string) error {
	dir, err := existing(filepath.Dir(path))
	if err != nil {
		return err
	}
	if !hasRepository(dir) {
		return nil
	}
	answer, err := gitIn(dir, "rev-parse", "--show-toplevel", "--git-path", "info/exclude")
	if err != nil {
		if _, missing := exec.LookPath("git"); missing != nil {
			return nil // Nobody commits here without it, and it is asked again for the next key.
		}
		var exited *exec.ExitError
		if errors.As(err, &exited) {
			said, _, _ := strings.Cut(strings.TrimSpace(string(exited.Stderr)), "\n")
			err = fmt.Errorf("Git can't read the repository around it (%s)", said)
			if strings.Contains(said, "dubious ownership") {
				err = errors.New("the repository around it belongs to another user, so Git doesn't read it; if you trust it, git config --global --add safe.directory names it")
			}
		}
		return err
	}
	top, exclude, _ := strings.Cut(strings.TrimSuffix(string(answer), "\n"), "\n")
	if !filepath.IsAbs(exclude) {
		exclude = filepath.Join(dir, exclude)
	}
	// The part of path that is not there yet has no links.
	missing, err := filepath.Rel(nearest(filepath.Dir(path)), path)
	if err != nil {
		return err
	}
	real := filepath.Join(dir, missing)
	if _, err := gitIn(dir, "check-ignore", "-q", "--no-index", "--", real); err == nil {
		return nil
	}
	pattern, err := filepath.Rel(top, filepath.Dir(real))
	if err != nil || pattern == ".." || strings.HasPrefix(pattern, ".."+string(filepath.Separator)) {
		return fmt.Errorf("it is not below %s", top)
	}
	line := "/" + escaped(filepath.ToSlash(pattern)) + "/"
	if pattern == "." {
		line = "/" + escaped(filepath.Base(real))
	}
	if err := addLine(exclude, line); err != nil {
		return err
	}
	if _, err := gitIn(dir, "check-ignore", "-q", "--no-index", "--", real); err != nil {
		return fmt.Errorf("a rule in %s has Git take it in all the same", top)
	}
	return nil
}

func addLine(path, line string) error {
	held, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	if len(held) > 0 && !bytes.HasSuffix(held, []byte("\n")) {
		line = "\n" + line
	}
	_, err = file.WriteString(line + "\n")
	return errors.Join(err, file.Close())
}

// gitIn is what git says in dir, with this user's settings, whatever repository the
// caller's environment names.
func gitIn(dir string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", append([]string{"--no-optional-locks", "-c", "core.fsmonitor=false", "-C", dir}, args...)...)
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if !slices.Contains([]string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY", "GIT_NAMESPACE", "GIT_PREFIX"}, name) {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "LC_ALL=C")
	return cmd.Output()
}

// existing is the nearest directory at or above dir that is there, without
// links.
func existing(dir string) (string, error) {
	return filepath.EvalSymlinks(nearest(dir))
}

func nearest(dir string) string {
	for {
		if info, err := os.Stat(dir); err == nil && info.IsDir() || filepath.Dir(dir) == dir {
			return dir
		}
		dir = filepath.Dir(dir)
	}
}

func hasRepository(dir string) bool {
	for ; ; dir = filepath.Dir(dir) {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return true
		}
		if filepath.Dir(dir) == dir {
			return false
		}
	}
}

// Within reports whether path is dir or below it.
func Within(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// escaped is path as a pattern that names it and nothing else.
func escaped(path string) string {
	return strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`, ` `, `\ `).Replace(path)
}
