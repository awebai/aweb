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
	"gopkg.in/yaml.v3"
)

// ControllersDir holds the namespace controller keys this home controls, in
// aw's format and layout (awconfig/controllers.go at 8a93651be7:
// controllers/<domain>.key and its metadata controllers/<domain>.yaml),
// inside the home instead of aw's ~/.awid (docs/design/aweb-cli.md §3.1).
const ControllersDir = "controllers"

// maxControllerMetaBytes bounds a controller metadata read; aw's are a few
// lines.
const maxControllerMetaBytes = 16 * 1024

// controllerFiles are the key and metadata paths for domain, which must be
// one path component.
func controllerFiles(root, domain string) (key, meta string, err error) {
	domain = awconfig.NormalizeDomain(domain)
	if domain == "" || domain == "." || domain == ".." || strings.ContainsAny(domain, "/\\\x00") {
		return "", "", fmt.Errorf("controller name %q is not one path component", domain)
	}
	dir := filepath.Join(root, ControllersDir)
	return filepath.Join(dir, domain+".key"), filepath.Join(dir, domain+".yaml"), nil
}

// controllersDir checks the home's controllers directory is its own: a
// directory, not a link. It is created when create is set and it is absent.
func controllersDir(root string, create bool) error {
	dir := filepath.Join(root, ControllersDir)
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) && create {
		return os.Mkdir(dir, 0o700)
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is not a directory of this home", filepath.ToSlash(dir))
	}
	return nil
}

// ControllerInvitationsDir and ControllerIssuanceDir are the namespace
// root's invitations and issuance log, beside its key as aw keeps them
// (awconfig.ControllerInvitationsDir and ControllerIssuanceDir at
// 8a93651be7: controllers/<domain>.invitations and <domain>.id-issuance).
func ControllerInvitationsDir(root, domain string) (string, error) {
	key, _, err := controllerFiles(root, domain)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(key, ".key") + ".invitations", nil
}

func ControllerIssuanceDir(root, domain string) (string, error) {
	key, _, err := controllerFiles(root, domain)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(key, ".key") + ".id-issuance", nil
}

// ControllerKeyPath is the controller key's path in the home.
func ControllerKeyPath(root, domain string) (string, error) {
	key, _, err := controllerFiles(root, domain)
	return key, err
}

// ControllerMetaPath is the controller metadata's path in the home.
func ControllerMetaPath(root, domain string) (string, error) {
	_, meta, err := controllerFiles(root, domain)
	return meta, err
}

// LoadControllerKey reads the namespace controller key the home holds for
// domain, only through the home's record reader, so a linked file or
// directory is refused. An absent key is os.ErrNotExist.
func LoadControllerKey(root, domain string) (ed25519.PrivateKey, error) {
	path, _, err := controllerFiles(root, domain)
	if err != nil {
		return nil, err
	}
	if err := controllersDir(root, false); err != nil {
		return nil, err
	}
	data, err := readRecord(path, maxPrivateKeyBytes)
	if err != nil {
		return nil, err
	}
	return awid.ParseSigningKey(data)
}

// LoadControllerMeta reads domain's controller metadata, in aw's format,
// through the home's record reader. An absent file is os.ErrNotExist.
func LoadControllerMeta(root, domain string) (*awconfig.ControllerMeta, error) {
	_, path, err := controllerFiles(root, domain)
	if err != nil {
		return nil, err
	}
	if err := controllersDir(root, false); err != nil {
		return nil, err
	}
	data, err := readRecord(path, maxControllerMetaBytes)
	if err != nil {
		return nil, err
	}
	var meta awconfig.ControllerMeta
	if err := yaml.Unmarshal(data, &meta); err != nil {
		return nil, err
	}
	return &meta, nil
}

// SaveControllerKey writes domain's controller key in aw's format, only when
// no key is there: a controller key is never replaced.
func SaveControllerKey(root, domain string, key ed25519.PrivateKey) error {
	if key == nil {
		return errors.New("nil controller key")
	}
	path, _, err := controllerFiles(root, domain)
	if err != nil {
		return err
	}
	if err := controllersDir(root, true); err != nil {
		return err
	}
	return awid.StoreSigningKeyFile(awid.SigningKeyFile{Path: path, Key: key, PathPolicy: awid.IdentityKeyPath, Exclusive: true})
}

// SaveControllerMeta writes domain's controller metadata as aw writes it.
func SaveControllerMeta(root, domain string, meta *awconfig.ControllerMeta) error {
	if meta == nil {
		return errors.New("nil controller meta")
	}
	_, path, err := controllerFiles(root, domain)
	if err != nil {
		return err
	}
	if err := controllersDir(root, true); err != nil {
		return err
	}
	data, err := yaml.Marshal(meta)
	if err != nil {
		return err
	}
	return awid.AtomicWriteFile(path, append([]byte(strings.TrimRight(string(data), "\n")), '\n'))
}
