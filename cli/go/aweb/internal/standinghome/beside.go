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
// writer, reader and remover of it takes its path from this function.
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

// MoveBeside moves name out of the home in root to its place beside it, for
// a home an unreleased build of this client wrote name in: no released
// client wrote it there. When both places hold one, the one beside the home
// stays and the home's is removed. It goes, with name's line in entries,
// once the machines that ran such a build have run this one.
func MoveBeside(root, name string) error {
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
	if _, err := os.Lstat(beside); err == nil {
		return os.Remove(inHome)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(besideDir(root), 0o700); err != nil {
		return err
	}
	return os.Rename(inHome, beside)
}
