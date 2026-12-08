//go:build windows

package localcustody

import "os"

// Windows private custody must not be accepted based on emulated POSIX bits.
// A platform credential provider is needed before this noninteractive lane can
// honestly promise owner-only signing-key custody there.
func checkOwner(_ string, _ os.FileInfo) error {
	return refusal("custody_provider_unavailable", "This platform needs an owner-only noninteractive founder credential provider; no keys or registry state were changed.")
}
