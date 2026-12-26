package githome

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/aweb/internal/userstate"
)

// KeepKeyOut makes sure that Git does not take the private key that is about
// to be written at path. In a repository that does not ignore it, the key's
// directory goes into that repository's info/exclude, which is this computer's
// alone; a key at the repository's top goes there by its own name. Below this
// user's own state (~/.config/aw) the state ignores itself as well, for a
// repository that is made around it later. Nothing is ever written into the
// key's directory: an identity home is closed, and a released client refuses
// one that holds a name it does not know.
func KeepKeyOut(path string) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if state, err := userstate.Dir(); err == nil && Within(state, path) {
		if err := IgnoreState(state); err != nil {
			return err
		}
	}
	return excludeInRepository(path)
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
	refused := func(err error) error {
		return fmt.Errorf("keep the private key %s out of Git's commits: %w. Nothing was written there", path, err)
	}
	answer, err := gitIn(dir, "rev-parse", "--show-toplevel", "--git-path", "info/exclude").Output()
	if err != nil {
		if _, missing := exec.LookPath("git"); missing != nil {
			return nil // Nobody commits here without it, and it is asked again for the next key.
		}
		var exited *exec.ExitError
		if errors.As(err, &exited) {
			err = fmt.Errorf("git says: %s", bytes.TrimSpace(exited.Stderr))
		}
		return refused(err)
	}
	top, exclude, _ := strings.Cut(strings.TrimSuffix(string(answer), "\n"), "\n")
	if !filepath.IsAbs(exclude) {
		exclude = filepath.Join(dir, exclude)
	}
	// The part of path that is not there yet has no links.
	missing, err := filepath.Rel(nearest(filepath.Dir(path)), path)
	if err != nil {
		return refused(err)
	}
	real := filepath.Join(dir, missing)
	if gitIn(dir, "check-ignore", "-q", "--no-index", "--", real).Run() == nil {
		return nil
	}
	pattern, err := filepath.Rel(top, filepath.Dir(real))
	if err != nil || pattern == ".." || strings.HasPrefix(pattern, ".."+string(filepath.Separator)) {
		return refused(fmt.Errorf("it is not below %s", top))
	}
	line := "/" + escaped(filepath.ToSlash(pattern)) + "/"
	if pattern == "." {
		line = "/" + escaped(filepath.Base(real))
	}
	if err := addLine(exclude, line); err != nil {
		return refused(err)
	}
	if err := gitIn(dir, "check-ignore", "-q", "--no-index", "--", real).Run(); err != nil {
		return refused(errors.New("a rule of this repository takes it in all the same"))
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

// gitIn is git in dir, whatever repository the caller's environment names.
func gitIn(dir string, args ...string) *exec.Cmd {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "GIT_") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	return cmd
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
