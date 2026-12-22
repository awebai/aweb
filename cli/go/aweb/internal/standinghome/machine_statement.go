package standinghome

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/aweb/internal/atomicfile"
)

// MachineStatementFile is the ID statement a registered identity keeps for
// the local seats under it (aweb-adyx.43.3). The machine reads its own
// statement from its registry with its own key, and a seat, which holds no
// key that can read it, carries the kept one for a team at another registry
// (docs/team-auth-envelope-v2.md, "Ordinary member standing"; docs/aweb-sot.md,
// "Local membership evidence for standing"). The file grants nothing: every
// reader verifies the statement again, against the registry's key and the
// certificate in its own chain, and the service decides standing from its
// applied feed.
const MachineStatementFile = "id-standing.json"

const (
	machineStatementVersion  = 1
	maxMachineStatementBytes = 16 * 1024
)

// MachineStatement is the kept statement and what it was read for: the
// identity, its key and its registry, and the digest of the certificate the
// statement binds.
type MachineStatement struct {
	Version           int             `json:"version"`
	ID                string          `json:"did_aw"`
	DIDKey            string          `json:"did_key"`
	Registry          string          `json:"registry_url"`
	CertificateSHA256 string          `json:"certificate_sha256"`
	Statement         json.RawMessage `json:"statement"`
}

// KeepMachineStatement replaces the home's kept statement. The caller has
// verified it for this home's own registered certificate and key.
func KeepMachineStatement(home Home, kept MachineStatement) error {
	if home.State != StateStanding {
		return fmt.Errorf("%s is not a standing home", home.Root)
	}
	kept.Version = machineStatementVersion
	if kept.ID == "" || kept.DIDKey == "" || kept.Registry == "" || kept.CertificateSHA256 == "" || len(kept.Statement) == 0 {
		return errors.New("a kept ID statement names its identity, key, registry, certificate and statement")
	}
	data, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	if len(data) > maxMachineStatementBytes {
		return fmt.Errorf("the ID statement to keep is larger than %d bytes", maxMachineStatementBytes)
	}
	return atomicfile.Write(filepath.Join(home.Root, MachineStatementFile), data, 0o600)
}

// ReadMachineStatement is the statement root keeps, read without a lock and
// without writing, or nil when it keeps none. A link, a special file or an
// oversized file refuses, as every record of a standing home does.
func ReadMachineStatement(root string) (*MachineStatement, error) {
	data, err := readRecord(filepath.Join(root, MachineStatementFile), maxMachineStatementBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var kept MachineStatement
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&kept); err != nil {
		return nil, fmt.Errorf("%s: %w", MachineStatementFile, err)
	}
	if kept.Version != machineStatementVersion || strings.TrimSpace(kept.ID) == "" || kept.DIDKey == "" || kept.Registry == "" || kept.CertificateSHA256 == "" || len(kept.Statement) == 0 {
		return nil, fmt.Errorf("%s is not a kept ID statement", MachineStatementFile)
	}
	return &kept, nil
}

// DropMachineStatement removes the home's kept statement, if any, so that its
// seats carry none from now on.
func DropMachineStatement(home Home) error {
	if home.State != StateStanding {
		return fmt.Errorf("%s is not a standing home", home.Root)
	}
	err := os.Remove(filepath.Join(home.Root, MachineStatementFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
