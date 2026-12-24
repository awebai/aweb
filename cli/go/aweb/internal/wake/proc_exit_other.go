//go:build !linux && !darwin

package wake

import "errors"

// ExitSeen cannot see a child's end before the child is collected on this
// system, and says so: its caller then has no process group it could signal
// as its own, and ends the command alone.
func ExitSeen(int) error { return errors.ErrUnsupported }
