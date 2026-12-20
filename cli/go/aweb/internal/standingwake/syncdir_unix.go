//go:build !windows

package standingwake

import "os"

// syncDir makes a directory's new entries durable.
func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
