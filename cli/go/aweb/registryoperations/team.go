// Package registryoperations exposes the standing registry's key-act writes
// to compatible new-line workflows. Frozen SDK methods retain their profile.
package registryoperations

import (
	"context"
	"crypto/ed25519"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standingregistry"
)

// CreateTeam uses the same modern key-act owner as native id team create.
// Its signed create_team claims include both the name and initial public key.
func CreateTeam(ctx context.Context, resolver awid.TXTResolver, registry, domain, name, displayName, teamKey string, controller ed25519.PrivateKey) (*awid.RegistryTeam, error) {
	return standingregistry.CreateTeam(ctx, resolver, registry, domain, name, displayName, teamKey, controller)
}
