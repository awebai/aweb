package awid

import "fmt"

// FrozenRegistryOrigin is the frozen service's registry. The clean client
// never selects it, and refuses it wherever it is named, pinned or
// discovered (docs/design/aweb-cli.md §3); it is named here, its one home,
// only to be refused and kept from grants. It is not a default.
const FrozenRegistryOrigin = "https://api.awid.ai"

// FrozenRegistry reports whether origin is the frozen service's registry.
func FrozenRegistry(origin string) bool {
	return SameRegistryOrigin(origin, FrozenRegistryOrigin)
}

// FrozenRegistryError refuses the frozen registry: DNSName is the _awid
// record that named it, or "" for a pin. It distinguishes a forbidden origin
// from an outage.
type FrozenRegistryError struct{ Origin, DNSName string }

func (e *FrozenRegistryError) Error() string {
	if e.DNSName != "" {
		return fmt.Sprintf("%s names the frozen registry %s", e.DNSName, e.Origin)
	}
	return fmt.Sprintf("the pinned registry %s is the frozen registry", e.Origin)
}
