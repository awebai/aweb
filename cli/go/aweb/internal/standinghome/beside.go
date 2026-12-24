package standinghome

import (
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
// for the machine's home only: a released client reports a fault for a file
// beside a founder's home.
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
