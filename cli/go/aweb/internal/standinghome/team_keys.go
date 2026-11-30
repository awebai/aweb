package standinghome

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

// TeamKeysDir holds the team keys this home controls, in aw's format and
// layout (awconfig/team_keys.go at 8a93651be7: team-keys/<domain>/<team>.key),
// inside the home instead of aw's ~/.awid (docs/trust-model.md: the team
// controller holds the team key).
const TeamKeysDir = "team-keys"

// ErrTeamKeyUnconfirmed is aw's refusal for a team key set aside as
// unconfirmed: no team key is read for that team until a registry read
// settles it.
var ErrTeamKeyUnconfirmed = awconfig.ErrTeamKeyUnconfirmed

// TeamKeyPath is the team key's path in the home, as aw names it.
func TeamKeyPath(root, domain, team string) string {
	return filepath.Join(root, TeamKeysDir, awconfig.NormalizeDomain(domain), strings.ToLower(strings.TrimSpace(team))+".key")
}

// teamKeyFile is TeamKeyPath for a domain and team that are each exactly one
// path component, refused otherwise. aw normalizes the two names without
// checking them as components, so a name holding a separator or a dot
// segment could lead the joined path out of the team-key directory.
func teamKeyFile(root, domain, team string) (string, error) {
	domain = awconfig.NormalizeDomain(domain)
	team = strings.ToLower(strings.TrimSpace(team))
	for _, name := range []string{domain, team} {
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
			return "", fmt.Errorf("team key name %q is not one path component", name)
		}
	}
	dir := filepath.Join(root, TeamKeysDir)
	path := filepath.Join(dir, domain, team+".key")
	if rel, err := filepath.Rel(dir, path); err != nil || rel != filepath.Join(domain, team+".key") {
		return "", fmt.Errorf("team key for %s/%s is not inside %s", domain, team, filepath.ToSlash(dir))
	}
	return path, nil
}

// LoadTeamKey reads the team key the home holds for domain/team. A domain or
// team that is not one path component is refused before any file is opened.
// An absent key is os.ErrNotExist. As in aw, a key set aside as unconfirmed
// is refused. The key is read only through the home's record reader, so a
// linked file or directory is refused, as for the home's other private keys
// (install 625e7bb4).
func LoadTeamKey(root, domain, team string) (ed25519.PrivateKey, error) {
	path, err := teamKeyFile(root, domain, team)
	if err != nil {
		return nil, err
	}
	for _, dir := range []string{filepath.Join(root, TeamKeysDir), filepath.Dir(path)} {
		info, err := os.Lstat(dir)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s is not a directory of this home", filepath.ToSlash(dir))
		}
	}
	if _, err := os.Lstat(path + ".unconfirmed"); err == nil {
		return nil, fmt.Errorf("team %s/%s: %w: %s holds a key that the registry has not confirmed", awconfig.NormalizeDomain(domain), strings.ToLower(strings.TrimSpace(team)), ErrTeamKeyUnconfirmed, filepath.ToSlash(path+".unconfirmed"))
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	data, err := readRecord(path, maxPrivateKeyBytes)
	if err != nil {
		return nil, err
	}
	return awid.ParseSigningKey(data)
}
