//go:build !unix

package standingwake

import "os"

// openLockDir opens path; its caller checks that the directory opened is the
// one it inspected.
func openLockDir(path string) (*os.File, error) {
	return os.Open(path)
}
