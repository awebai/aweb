package awconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/atomicfile"
)

var idIssuanceFileName = regexp.MustCompile(`^sha256:([0-9a-f]{64})$`)

// IdentityIssuanceDir is where an identity's signer records the ID
// certificates it issued: inside that identity's own home.
func IdentityIssuanceDir(identityHome string) string {
	return filepath.Join(identityHome, "id-issuance")
}

// IDIssuanceFileStore keeps one durable file per issued certificate, named by
// its certificate ID. Callers hold the identity's transaction lock across a
// read-modify-write.
type IDIssuanceFileStore struct {
	Dir string
}

// files is the store's directory, read as the home's records are read.
func (s IDIssuanceFileStore) files() fs.FS { return recordDir(s.Dir) }

func (s IDIssuanceFileStore) path(certificateID string) (string, error) {
	m := idIssuanceFileName.FindStringSubmatch(certificateID)
	if m == nil {
		return "", fmt.Errorf("invalid certificate ID %q", certificateID)
	}
	return filepath.Join(s.Dir, m[1]+".json"), nil
}

// directory checks the store's directory: a real directory of mode 0700,
// never a symlink. With create, a missing directory is made and the identity
// home synced so the new name survives a crash.
func (s IDIssuanceFileStore) directory(create bool) (bool, error) {
	info, err := os.Lstat(s.Dir)
	if errors.Is(err, os.ErrNotExist) {
		if !create {
			return false, nil
		}
		if err := os.Mkdir(s.Dir, 0o700); err != nil {
			return false, err
		}
		return true, atomicfile.SyncDir(filepath.Dir(s.Dir))
	}
	if err != nil {
		return false, err
	}
	if !info.IsDir() {
		return false, fmt.Errorf("issuance directory %s is not a directory", s.Dir)
	}
	if info.Mode().Perm() != 0o700 {
		return false, fmt.Errorf("issuance directory %s must have mode 0700, has %v", s.Dir, info.Mode().Perm())
	}
	return true, nil
}

func (s IDIssuanceFileStore) Entry(certificateID string) (*awid.IDIssuanceEntry, error) {
	return s.readEntry(s.files(), certificateID)
}

func (s IDIssuanceFileStore) readEntry(files fs.FS, certificateID string) (*awid.IDIssuanceEntry, error) {
	path, err := s.path(certificateID)
	if err != nil {
		return nil, err
	}
	if exists, err := s.directory(false); err != nil || !exists {
		return nil, err
	}
	data, err := fs.ReadFile(files, filepath.Base(path))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	entry, err := decodeIDIssuanceEntry(data)
	if err != nil {
		return nil, fmt.Errorf("issuance entry %s: %w", path, err)
	}
	if entry.CertificateID != certificateID {
		return nil, fmt.Errorf("issuance entry %s records %s", path, entry.CertificateID)
	}
	return entry, nil
}

// EntryForSubject is the entry of a certificate issued to subject, or nil.
// A crash between recording a certificate and the step that follows finds it
// here, so the same certificate is released again instead of a second one.
func (s IDIssuanceFileStore) EntryForSubject(subject string) (*awid.IDIssuanceEntry, error) {
	return s.find(func(entry *awid.IDIssuanceEntry) bool {
		certificate, _ := entry.Signed["certificate"].(map[string]any)
		return certificate != nil && certificate["id"] == subject
	})
}

// Subjects are the distinct IDs this identity has issued certificates to, in
// the order of their first certificate's ID: the children that name it as
// their parent.
func (s IDIssuanceFileStore) Subjects() ([]string, error) {
	entries, err := s.filter(func(*awid.IDIssuanceEntry) bool { return true }, false)
	if err != nil {
		return nil, err
	}
	var subjects []string
	seen := map[string]bool{}
	for _, entry := range entries {
		certificate, _ := entry.Signed["certificate"].(map[string]any)
		if id, _ := certificate["id"].(string); id != "" && !seen[id] {
			seen[id] = true
			subjects = append(subjects, id)
		}
	}
	return subjects, nil
}

// ResignEntries are the entries that carry a received re-sign request, in
// the order of their certificate IDs.
func (s IDIssuanceFileStore) ResignEntries() ([]*awid.IDIssuanceEntry, error) {
	return s.filter(func(entry *awid.IDIssuanceEntry) bool { return entry.Resign != nil }, false)
}

func (s IDIssuanceFileStore) find(match func(*awid.IDIssuanceEntry) bool) (*awid.IDIssuanceEntry, error) {
	found, err := s.filter(match, true)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return found[0], nil
}

func (s IDIssuanceFileStore) filter(match func(*awid.IDIssuanceEntry) bool, first bool) ([]*awid.IDIssuanceEntry, error) {
	if exists, err := s.directory(false); err != nil || !exists {
		return nil, err
	}
	names, err := fs.ReadDir(s.files(), ".")
	if err != nil {
		return nil, err
	}
	var found []*awid.IDIssuanceEntry
	for _, name := range names {
		base, ok := strings.CutSuffix(name.Name(), ".json")
		if !ok || name.IsDir() {
			continue
		}
		entry, err := s.Entry("sha256:" + base)
		if err != nil {
			return nil, err
		}
		if entry != nil && match(entry) {
			found = append(found, entry)
			if first {
				break
			}
		}
	}
	return found, nil
}

// Put durably replaces the entry: the file and the directory that names it
// are both synced before Put returns.
func (s IDIssuanceFileStore) Put(entry *awid.IDIssuanceEntry) error {
	return (issuanceRequestIndex{store: s, files: s.files()}).put(entry)
}

func (s IDIssuanceFileStore) writeEntry(entry *awid.IDIssuanceEntry) error {
	path, err := s.path(entry.CertificateID)
	if err != nil {
		return err
	}
	if _, err := s.directory(true); err != nil {
		return err
	}
	data, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(path, append(data, '\n'))
}

func decodeIDIssuanceEntry(data []byte) (*awid.IDIssuanceEntry, error) {
	var entry awid.IDIssuanceEntry
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := d.Decode(&entry); err != nil {
		return nil, err
	}
	return &entry, nil
}
