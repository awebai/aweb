package standinghome

import (
	"encoding/json"
	"fmt"
	"path/filepath"

	"github.com/awebai/aw/internal/atomicfile"
)

// IdentityFile holds the home's completed identity (B9 §3.1).
const IdentityFile = "identity.json"

const maxIdentityBytes = 16 * 1024

// Identity is the home's completed identity: its key, and for a registered
// machine or agent its did:aw, domain and the registry it is pinned to.
type Identity struct {
	DIDKey         string `json:"did_key"`
	DIDAW          string `json:"did_aw,omitempty"`
	Domain         string `json:"domain,omitempty"`
	Registry       string `json:"registry,omitempty"`
	RegistryStatus string `json:"registry_status,omitempty"`
}

// SaveIdentity writes the identity record atomically. The caller holds the
// home lock.
func SaveIdentity(root string, identity Identity) error {
	data, err := json.MarshalIndent(identity, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(root, IdentityFile), append(data, '\n'), 0o600)
}

// LoadIdentity reads the identity record through the record reader.
func LoadIdentity(root string) (Identity, error) {
	data, err := readRecord(filepath.Join(root, IdentityFile), maxIdentityBytes)
	if err != nil {
		return Identity{}, fmt.Errorf("read the identity of %s: %w", filepath.ToSlash(root), err)
	}
	var identity Identity
	if err := json.Unmarshal(data, &identity); err != nil {
		return Identity{}, fmt.Errorf("read the identity of %s: %w", filepath.ToSlash(root), err)
	}
	if identity.DIDKey == "" {
		return Identity{}, fmt.Errorf("the identity of %s has no did_key", filepath.ToSlash(root))
	}
	return identity, nil
}
