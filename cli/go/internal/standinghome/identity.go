package standinghome

import (
	"fmt"
	"path/filepath"

	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
)

// IdentityFile is aw's identity record, which a standing home holds too.
const IdentityFile = "identity.yaml"

// SaveIdentity writes state as aw's identity.yaml, under the exclusive
// standing-home lock, as every writer of the home's credentials does
// (Antares f164b549). It is aw's saveWorktreeIdentityWithRegistryOrigin
// (cli/go/cmd/aw/registry_trust.go:93): the operator's registry origin is
// recorded only when it is the registry the operator named. Unlike aw, an
// inherited AWID_REGISTRY_URL is never that registry, so a standing identity
// is never pinned by the environment. No network is used under the lock.
func SaveIdentity(home Home, state *awconfig.WorktreeIdentity, operatorRegistry string) error {
	lock, err := awconfig.TryLockExistingExclusive(filepath.Join(home.Root, MarkerFile))
	if err != nil {
		return fmt.Errorf("take the standing home lock of %s: %w", filepath.ToSlash(home.Root), err)
	}
	defer lock.Close()
	return WriteIdentity(home, state, operatorRegistry)
}

// WriteIdentity is SaveIdentity's write, for a caller that already holds the
// standing-home lock exclusively and rechecks under it the facts the identity
// relies on before writing it.
func WriteIdentity(home Home, state *awconfig.WorktreeIdentity, operatorRegistry string) error {
	state.RegistryOperatorOrigin = ""
	if operatorRegistry != "" && awid.SameRegistryOrigin(state.RegistryURL, operatorRegistry) {
		state.RegistryOperatorOrigin = operatorRegistry
	}
	return awconfig.SaveWorktreeIdentityTo(filepath.Join(home.Root, IdentityFile), state)
}
