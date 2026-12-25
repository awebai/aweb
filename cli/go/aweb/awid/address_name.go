package awid

import (
	"fmt"
	"regexp"
)

var addressName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// RequireAddressName refuses a name no new address can have: the registry's
// one grammar for people and agents (docs/awid-sot.md, "Addresses"). An address
// registered before that rule keeps its name and is read and deleted by it.
func RequireAddressName(name string) error {
	if !addressName.MatchString(name) {
		return fmt.Errorf("invalid address name %q: use 1 to 64 lower-case letters, digits, '-' or '_', starting with a letter or digit", name)
	}
	return nil
}
