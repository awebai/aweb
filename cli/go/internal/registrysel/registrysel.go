// Package registrysel decides, for the clean client, which registry an
// identity's evidence may come from. Only aweb uses it.
package registrysel

import (
	"context"
	"fmt"
	"strings"

	"github.com/awebai/aw/awid"
)

// Frozen reports whether origin is the frozen service's registry, which a
// standing identity never uses (docs/design/aweb-cli.md §3).
func Frozen(origin string) bool {
	return awid.SameRegistryOrigin(origin, awid.DefaultAWIDRegistryURL)
}

// CheckPin refuses, before any registry request, a pin that is frozen, a
// domain with no _awid record, a record that explicitly names the frozen
// registry, and a record that names a registry other than the pin. A record
// that names no registry leaves the pin standing: the clean client never
// reads an omitted field as the frozen default.
func CheckPin(ctx context.Context, resolver awid.TXTResolver, domain, pin string) error {
	if Frozen(pin) {
		return fmt.Errorf("the pinned registry %s is the frozen registry", pin)
	}
	authority, err := awid.DiscoverAuthoritativeRegistry(ctx, resolver, domain)
	if err != nil {
		return fmt.Errorf("lookup %s: %w", awid.AWIDTXTName(domain), err)
	}
	if authority.ControllerDID == "" {
		return fmt.Errorf("%s has no _awid record", domain)
	}
	explicit, err := explicitRegistry(ctx, resolver, authority.DNSName)
	if err != nil {
		return err
	}
	switch {
	case explicit == "":
		return nil
	case Frozen(explicit):
		return fmt.Errorf("%s names the frozen registry %s", authority.DNSName, explicit)
	case !awid.SameRegistryOrigin(explicit, pin):
		return fmt.Errorf("%s names the registry %s, not this home's pinned registry %s", authority.DNSName, explicit, pin)
	}
	return nil
}

// explicitRegistry is the registry field the awid record at dnsName states,
// or "" when it states none. The shared parser fills an omitted field with
// the frozen default, so the field is read here as written.
func explicitRegistry(ctx context.Context, resolver awid.TXTResolver, dnsName string) (string, error) {
	records, err := resolver.LookupTXT(ctx, dnsName)
	if err != nil {
		return "", fmt.Errorf("lookup %s: %w", dnsName, err)
	}
	var record string
	for _, candidate := range records {
		candidate = strings.TrimSpace(candidate)
		if strings.HasPrefix(candidate, "awid=") {
			if record != "" {
				return "", fmt.Errorf("multiple awid TXT records found at %s", dnsName)
			}
			record = candidate
		}
	}
	for _, part := range strings.Split(record, ";") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.TrimSpace(key) == "registry" {
			return strings.TrimSpace(value), nil
		}
	}
	return "", nil
}
