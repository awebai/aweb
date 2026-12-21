// Package registrysel decides, for the clean client, which registry an
// identity's evidence may come from. The public registryselection bridge lets
// compatible frontends reuse this owner.
package registrysel

import (
	"context"
	"fmt"

	"github.com/awebai/aw/aweb/awid"
)

// FrozenRegistryError distinguishes a forbidden frozen origin from an outage.
// Error text preserves the existing clean-client diagnostic.
type FrozenRegistryError struct{ Origin, DNSName string }

func (e *FrozenRegistryError) Error() string {
	if e.DNSName != "" {
		return fmt.Sprintf("%s names the frozen registry %s", e.DNSName, e.Origin)
	}
	return fmt.Sprintf("the pinned registry %s is the frozen registry", e.Origin)
}

type RegistryMismatchError struct{ DNSName, Found, Expected string }

func (e *RegistryMismatchError) Error() string {
	return fmt.Sprintf("%s names the registry %s, not this home's pinned registry %s", e.DNSName, e.Found, e.Expected)
}

// FrozenOrigin is the frozen service's registry. The clean client never
// selects it: it is named here only so that it can be refused wherever it is
// named, pinned or discovered (docs/design/aweb-cli.md §3), and kept from
// grants. It is not a default.
const FrozenOrigin = "https://api.awid.ai"

// Frozen reports whether origin is the frozen service's registry, which a
// standing identity never uses (docs/design/aweb-cli.md §3).
func Frozen(origin string) bool {
	return awid.SameRegistryOrigin(origin, FrozenOrigin)
}

// CheckPin refuses, before any registry request, a domain with no _awid
// record, a record that names the frozen registry, and a record that names a
// registry other than pin. A record that names no registry leaves the pin
// standing. It returns the authority parsed from the one record it checked,
// so the caller routes status by that same record.
func CheckPin(ctx context.Context, resolver awid.TXTResolver, domain, pin string) (awid.DomainAuthority, error) {
	if Frozen(pin) {
		return awid.DomainAuthority{}, &FrozenRegistryError{Origin: pin}
	}
	if resolver == nil {
		resolver = &awid.NetTXTResolver{}
	}
	found, err := awid.DiscoverAuthoritativeRegistry(ctx, resolver, domain)
	if err != nil {
		return awid.DomainAuthority{}, fmt.Errorf("lookup %s: %w", awid.AWIDTXTName(domain), err)
	}
	if found.ControllerDID == "" {
		return awid.DomainAuthority{}, fmt.Errorf("%s has no _awid record", domain)
	}
	switch named := found.RegistryURL; {
	case named == "":
	case Frozen(named):
		return awid.DomainAuthority{}, &FrozenRegistryError{Origin: named, DNSName: found.DNSName}
	case !awid.SameRegistryOrigin(named, pin):
		return awid.DomainAuthority{}, &RegistryMismatchError{DNSName: found.DNSName, Found: named, Expected: pin}
	}
	// Status is read from the pin, which this record now allows.
	found.RegistryURL = pin
	return found, nil
}

// DomainRegistry is the registry domain's own _awid record names, chosen
// apart from any team's pin, as aw's domain route chooses it
// (cli/go/cmd/aw/registry_authority.go:59-60 at 8a93651be7). A record that
// names no registry leaves pin, as CheckPin reads it; the frozen registry and
// a domain with no record are refused.
func DomainRegistry(ctx context.Context, resolver awid.TXTResolver, domain, pin string) (string, error) {
	found, err := awid.DiscoverAuthoritativeRegistry(ctx, resolver, domain)
	if err != nil {
		return "", fmt.Errorf("lookup %s: %w", awid.AWIDTXTName(domain), err)
	}
	if found.ControllerDID == "" {
		return "", fmt.Errorf("%s has no _awid record", domain)
	}
	registry := found.RegistryURL
	if registry == "" {
		registry = pin
	}
	if Frozen(registry) {
		return "", fmt.Errorf("%s names the frozen registry %s", found.DNSName, registry)
	}
	return awid.CanonicalRegistryServerOrigin(registry)
}

// Client is the registry client for a standing identity pinned to pin: it
// refuses the frozen registry before any request, and trusts pin. It is aw's
// newAWIDRegistryClient (cli/go/cmd/aw/registry_trust.go:53) with the
// standing pin as the one origin the client adds.
func Client(resolver awid.TXTResolver, pin string) (*awid.RegistryClient, error) {
	if Frozen(pin) {
		return nil, &FrozenRegistryError{Origin: pin}
	}
	client := awid.NewAWIDRegistryClient(nil, resolver)
	if err := client.Resolver.TrustRegistryOrigin(pin); err != nil {
		return nil, err
	}
	return client, nil
}
