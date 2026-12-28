package standinghome

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/awebai/aw/aweb/internal/atomicfile"
)

// besideSuffix names the directory beside a home: the home's own name and
// this.
const besideSuffix = "-local"

// BesidePath is where this client keeps name for the home in root when name
// is no part of the identity: in a directory beside the home, never in it.
// A released client refuses a home that holds a name it does not know
// (entries), so what a later client adds for a home goes here, and every
// writer, reader and remover of it takes its path from this function. It is
// for the machine's home and an agent's seat only: a released client reports a
// fault for a file beside a founder's home.
func BesidePath(root, name string) string {
	return filepath.Join(besideDir(root), name)
}

func besideDir(root string) string { return filepath.Clean(root) + besideSuffix }

// WriteBeside writes data as name beside the home in root, private to this
// user, making the directory when it is not there.
func WriteBeside(root, name string, data []byte) error {
	if err := os.MkdirAll(besideDir(root), 0o700); err != nil {
		return err
	}
	return atomicfile.Write(BesidePath(root, name), data, 0o600)
}

// RemoveBeside removes everything kept beside the home in root. Whoever
// removes a home calls it.
func RemoveBeside(root string) error {
	return os.RemoveAll(besideDir(root))
}

// beforeBesideLink is a test's hook between MoveBeside's look at the home's
// copy and its move.
var beforeBesideLink func()

// MoveBeside moves name out of the home in root to its place beside it, for
// a home an unreleased build of this client wrote name in: no released
// client wrote it there. It never replaces what is beside the home: when
// that reads as name's own, by valid, the home's copy is removed, and when
// it does not, the home's copy stays and the caller's read says what is
// wrong. Two readers that move at once leave one copy, beside the home. It
// goes, with name's line in entries, once the machines that ran such a
// build have run this one.
func MoveBeside(root, name string, valid func([]byte) bool) error {
	inHome, beside := filepath.Join(root, name), BesidePath(root, name)
	info, err := os.Lstat(inHome)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", inHome)
	}
	if err := os.MkdirAll(besideDir(root), 0o700); err != nil {
		return err
	}
	if beforeBesideLink != nil {
		beforeBesideLink()
	}
	// A link takes the place only when nothing holds it.
	if err := os.Link(inHome, beside); errors.Is(err, fs.ErrNotExist) {
		// The home's copy is gone since it was seen: another reader moved
		// it, and what is beside the home is the caller's to read.
		if _, gone := os.Lstat(inHome); errors.Is(gone, fs.ErrNotExist) {
			return nil
		}
		return err
	} else if err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if data, err := os.ReadFile(beside); err != nil || !valid(data) {
		return nil
	}
	if err := os.Remove(inHome); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
