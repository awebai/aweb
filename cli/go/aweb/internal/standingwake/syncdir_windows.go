//go:build windows

package standingwake

// syncDir is a no-op on Windows, which cannot open a directory for sync; the
// rename itself is durable once MoveFileEx returns.
func syncDir(string) error { return nil }
