package orgcreate

import "crypto/ed25519"

// CheckProtectedPath shares the founder custody rule with hosted first-account
// orchestration. Neither route borrows an acting agent's identity home.
func CheckProtectedPath(path string, directory bool) error     { return protected(path, directory) }
func LoadProtectedKey(path string) (ed25519.PrivateKey, error) { return loadKey(path) }

// ProtectCustodyHome excludes a selected private home before the first file.
func ProtectCustodyHome(home string) error { return protectGitCustody(home) }
