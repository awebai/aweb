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

// ErrTeamKeyNotExpected is aw's refusal to remove or move a team key file
// that holds another key than the one a run created.
var ErrTeamKeyNotExpected = awconfig.ErrTeamKeyNotExpected

// teamKeyDirs checks the home's team-key directory and the domain's
// directory under it are the home's own: directories, not links. With
// create, an absent one is made.
func teamKeyDirs(root, path string, create bool) error {
	for _, dir := range []string{filepath.Join(root, TeamKeysDir), filepath.Dir(path)} {
		info, err := os.Lstat(dir)
		if errors.Is(err, os.ErrNotExist) && create {
			if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
				return err
			}
			info, err = os.Lstat(dir)
		}
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is not a directory of this home", filepath.ToSlash(dir))
		}
	}
	return nil
}

// TeamKeyExists reports whether the home holds a team key for domain/team.
// As in aw (awconfig.TeamKeyExists), a key set aside as unconfirmed is
// neither held nor absent: it is refused with ErrTeamKeyUnconfirmed.
func TeamKeyExists(root, domain, team string) (bool, error) {
	path, err := teamKeyFile(root, domain, team)
	if err != nil {
		return false, err
	}
	if _, err := os.Lstat(path + ".unconfirmed"); err == nil {
		return false, fmt.Errorf("team %s/%s: %w: %s holds a key that the registry has not confirmed", awconfig.NormalizeDomain(domain), strings.ToLower(strings.TrimSpace(team)), ErrTeamKeyUnconfirmed, filepath.ToSlash(path+".unconfirmed"))
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	_, err = os.Lstat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// CreateTeamKey saves the key of a team this home is creating, as aw's
// awconfig.CreateTeamKey does: it never replaces a key file, and when one is
// already there it fails with an error matching os.ErrExist.
func CreateTeamKey(root, domain, team string, key ed25519.PrivateKey) error {
	if key == nil {
		return errors.New("nil team key")
	}
	path, err := teamKeyFile(root, domain, team)
	if err != nil {
		return err
	}
	if err := teamKeyDirs(root, path, true); err != nil {
		return err
	}
	return awid.StoreSigningKeyFile(awid.SigningKeyFile{Path: path, Key: key, PathPolicy: awid.IdentityKeyPath, Exclusive: true})
}

// RemoveTeamKey deletes the team key file only when it holds expected: the
// key a run created and never registered (awconfig.RemoveTeamKey).
func RemoveTeamKey(root, domain, team string, expected ed25519.PublicKey) error {
	path, err := teamKeyFile(root, domain, team)
	if err != nil {
		return err
	}
	if err := teamKeyFileHolds(root, path, expected); err != nil {
		return err
	}
	return os.Remove(path)
}

// SetAsideUnconfirmedTeamKey moves the team key file holding expected to
// <team>.key.unconfirmed, as aw's awconfig.SetAsideUnconfirmedTeamKey does:
// a hard link then an unlink in the same directory, never replacing a key
// already set aside. It returns the set-aside path.
func SetAsideUnconfirmedTeamKey(root, domain, team string, expected ed25519.PublicKey) (string, error) {
	path, err := teamKeyFile(root, domain, team)
	if err != nil {
		return "", err
	}
	if err := teamKeyFileHolds(root, path, expected); err != nil {
		return "", err
	}
	aside := path + ".unconfirmed"
	if err := os.Link(path, aside); err != nil {
		return "", err
	}
	if err := os.Remove(path); err != nil {
		return "", err
	}
	return aside, nil
}

// LoadUnconfirmedTeamKey returns the key set aside for domain/team and its
// path, or a nil key when there is none (awconfig.LoadUnconfirmedTeamKey).
func LoadUnconfirmedTeamKey(root, domain, team string) (ed25519.PrivateKey, string, error) {
	path, err := teamKeyFile(root, domain, team)
	if err != nil {
		return nil, "", err
	}
	aside := path + ".unconfirmed"
	if _, err := os.Lstat(aside); errors.Is(err, os.ErrNotExist) {
		return nil, aside, nil
	}
	if err := teamKeyDirs(root, path, false); err != nil {
		return nil, aside, err
	}
	data, err := readRecord(aside, maxPrivateKeyBytes)
	if err != nil {
		return nil, aside, err
	}
	key, err := awid.ParseSigningKey(data)
	if err != nil {
		return nil, aside, fmt.Errorf("%s: %w", filepath.ToSlash(aside), err)
	}
	return key, aside, nil
}

// RestoreUnconfirmedTeamKey makes the set-aside key the team key again once
// the registry has confirmed it pins that key (awconfig.
// RestoreUnconfirmedTeamKey), only while the set-aside file still holds
// expected, the key the registry was read with: a key set aside since is
// refused with ErrTeamKeyNotExpected and left in place. It links the file
// back, never replacing a different team key file, then removes the
// set-aside name.
func RestoreUnconfirmedTeamKey(root, domain, team string, expected ed25519.PublicKey) error {
	path, err := teamKeyFile(root, domain, team)
	if err != nil {
		return err
	}
	aside := path + ".unconfirmed"
	if err := teamKeyFileHolds(root, aside, expected); err != nil {
		return err
	}
	if err := os.Link(aside, path); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		if err := teamKeyFileHolds(root, path, expected); err != nil {
			return err
		}
	}
	return os.Remove(aside)
}

// RemoveUnconfirmedTeamKey deletes the set-aside key once the registry has
// confirmed it pins another key, only while the file still holds expected
// (awconfig.RemoveUnconfirmedTeamKey).
func RemoveUnconfirmedTeamKey(root, domain, team string, expected ed25519.PublicKey) error {
	path, err := teamKeyFile(root, domain, team)
	if err != nil {
		return err
	}
	aside := path + ".unconfirmed"
	if err := teamKeyFileHolds(root, aside, expected); err != nil {
		return err
	}
	return os.Remove(aside)
}

// teamKeyFileHolds is nil when the key file at path, read through the home's
// record reader, holds expected, and matches ErrTeamKeyNotExpected when it
// holds another key.
func teamKeyFileHolds(root, path string, expected ed25519.PublicKey) error {
	if err := teamKeyDirs(root, path, false); err != nil {
		return err
	}
	data, err := readRecord(path, maxPrivateKeyBytes)
	if err != nil {
		return err
	}
	key, err := awid.ParseSigningKey(data)
	if err != nil {
		return fmt.Errorf("%s: %w", filepath.ToSlash(path), err)
	}
	held, ok := key.Public().(ed25519.PublicKey)
	if !ok || !held.Equal(expected) {
		return fmt.Errorf("%s: %w", filepath.ToSlash(path), ErrTeamKeyNotExpected)
	}
	return nil
}
