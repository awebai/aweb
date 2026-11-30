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

// CheckPin refuses, before any registry request, a domain with no _awid
// record, a record that explicitly names the frozen registry, and a record
// that names a registry other than pin. A record that names no registry
// leaves the pin standing: the clean client never reads an omitted field as
// the frozen default. It returns the authority parsed from the one record it
// checked, so the caller routes status by that same record.
func CheckPin(ctx context.Context, resolver awid.TXTResolver, domain, pin string) (awid.DomainAuthority, error) {
	if Frozen(pin) {
		return awid.DomainAuthority{}, fmt.Errorf("the pinned registry %s is the frozen registry", pin)
	}
	found, err := awid.DiscoverAuthoritativeRegistry(ctx, resolver, domain)
	if err != nil {
		return awid.DomainAuthority{}, fmt.Errorf("lookup %s: %w", awid.AWIDTXTName(domain), err)
	}
	if found.ControllerDID == "" {
		return awid.DomainAuthority{}, fmt.Errorf("%s has no _awid record", domain)
	}
	record, err := awidRecord(ctx, resolver, found.DNSName)
	if err != nil {
		return awid.DomainAuthority{}, err
	}
	authority, err := awid.ParseAWIDTXTRecord(record, found.DNSName)
	if err != nil {
		return awid.DomainAuthority{}, err
	}
	authority.Inherited = found.Inherited
	switch explicit := explicitRegistry(record); {
	case explicit == "":
	case Frozen(explicit):
		return awid.DomainAuthority{}, fmt.Errorf("%s names the frozen registry %s", found.DNSName, explicit)
	case !awid.SameRegistryOrigin(explicit, pin):
		return awid.DomainAuthority{}, fmt.Errorf("%s names the registry %s, not this home's pinned registry %s", found.DNSName, explicit, pin)
	}
	// Status is read from the pin, which this record now allows.
	authority.RegistryURL = pin
	return authority, nil
}

// awidRecord is the one awid record at dnsName.
func awidRecord(ctx context.Context, resolver awid.TXTResolver, dnsName string) (string, error) {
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
	if record == "" {
		return "", fmt.Errorf("%s has no awid record", dnsName)
	}
	return record, nil
}

// explicitRegistry is the registry field record states, or "" when it states
// none. The shared parser fills an omitted field with the frozen default, so
// the field is read here as written.
func explicitRegistry(record string) string {
	for _, part := range strings.Split(record, ";") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.TrimSpace(key) == "registry" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
