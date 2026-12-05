// Package orgdefinition reads an organisation's definition (aweb-org.yaml)
// against the registry that holds its authority.
package orgdefinition

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/awebai/aw/aweb/awid"
)

var (
	// ErrAgentUnresolved: the registry has no address for the permanent agent.
	ErrAgentUnresolved = errors.New("agent_unresolved")
	// ErrRegistryUnavailable: the registry could not answer, so nothing is known.
	ErrRegistryUnavailable = errors.New("registry_unavailable")
)

// PermanentAgent is a permanent agent's registered identity.
type PermanentAgent struct {
	Name    string
	Address string
	DIDAW   string
}

// ResolvePermanentAgent resolves the permanent agent the definition keys by
// name to the did:aw its address names in the organisation's namespace at the
// selected registry (spec §7:382).
func ResolvePermanentAgent(ctx context.Context, registry *awid.RegistryClient, registryURL, domain, name string) (PermanentAgent, error) {
	address := domain + "/" + name
	record, _, err := registry.GetNamespaceAddressAt(ctx, registryURL, domain, name)
	var refused *awid.RegistryError
	if errors.As(err, &refused) && refused.StatusCode == http.StatusNotFound {
		return PermanentAgent{}, fmt.Errorf("%w: %s has no address at %s", ErrAgentUnresolved, address, registryURL)
	}
	if err != nil {
		return PermanentAgent{}, fmt.Errorf("%w: resolve %s: %v", ErrRegistryUnavailable, address, err)
	}
	if record.Domain != domain || record.Name != name || !awid.RegisteredIDValid(record.DIDAW) {
		return PermanentAgent{}, fmt.Errorf("%w: the registry answered %s/%s as %q for %s", ErrRegistryUnavailable, record.Domain, record.Name, record.DIDAW, address)
	}
	return PermanentAgent{Name: name, Address: address, DIDAW: record.DIDAW}, nil
}
