// Package registryselection exposes the clean client's registry-pin policy to
// the compatible public frontend without copying its authority decision.
package registryselection

import (
	"context"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

type FrozenRegistryError = registrysel.FrozenRegistryError
type RegistryMismatchError = registrysel.RegistryMismatchError

func Frozen(origin string) bool { return registrysel.Frozen(origin) }
func CheckPin(ctx context.Context, resolver awid.TXTResolver, domain, pin string) (awid.DomainAuthority, error) {
	return registrysel.CheckPin(ctx, resolver, domain, pin)
}
