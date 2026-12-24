package awid

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
)

// The machine-shared status cache (docs/id-certificates.md §4): the entries
// a status client read, kept one to a file in a private directory of the
// machine's identity home, so that the processes of one start share one
// read. Only this client writes a file, from its own fetch; only a call
// site whose share names the directory reads one; a live read never does.
// A file is this client's cache, not a registry witness: one that is not
// exactly what this client would have written there is no entry, and the
// reader asks the registry.

const (
	idStatusFileVersion = 1
	// idStatusFileLimit bounds an entry's file by the bound of the answer
	// it holds.
	idStatusFileLimit = MaxResponseSize + 4096
)

type idStatusFile struct {
	V         int            `json:"v"`
	Key       string         `json:"key"`
	FetchedAt int64          `json:"fetched_at"`
	Status    map[string]any `json:"status"`
	Authority map[string]any `json:"authority"`
}

// idStatusFilePath is the file of key's entry in dir.
func idStatusFilePath(dir, key string) string {
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(dir, hex.EncodeToString(sum[:])+".json")
}

// fileEntry is key's entry in the share's directory, or nil: the directory
// and the file are this OS user's own and private, the file is the entry of
// exactly this key, and its namespace authority is the share's. Its age is
// the caller's to judge.
func (share *IDStatusShare) fileEntry(key string) *idStatusEntry {
	raw, err := readIDStatusFile(share.Dir, idStatusFilePath(share.Dir, key))
	if err != nil {
		return nil
	}
	var file idStatusFile
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&file); err != nil || d.More() {
		return nil
	}
	if file.V != idStatusFileVersion || file.Key != key || file.Status == nil {
		return nil
	}
	if file.Authority["controller_key"] != share.Authority.ControllerDID || file.Authority["dns_name"] != share.Authority.DNSName ||
		file.Authority["inherited"] != share.Authority.Inherited {
		return nil
	}
	return &idStatusEntry{fetchedAt: file.FetchedAt, status: file.Status, authority: file.Authority}
}

// keepFile leaves entry in the share's directory as key's, unless the entry
// there is a later observation. A failure leaves no file: the next process
// reads the registry.
func (share *IDStatusShare) keepFile(key string, entry *idStatusEntry) {
	if kept := share.fileEntry(key); kept != nil && kept.fetchedAt > entry.fetchedAt {
		return
	}
	raw, err := json.Marshal(idStatusFile{V: idStatusFileVersion, Key: key, FetchedAt: entry.fetchedAt, Status: entry.status, Authority: entry.authority})
	if err != nil {
		return
	}
	_ = writeIDStatusFile(share.Dir, idStatusFilePath(share.Dir, key), raw)
}

// dropFile removes key's entry from the share's directory.
func (share *IDStatusShare) dropFile(key string) {
	_ = removeIDStatusFile(share.Dir, idStatusFilePath(share.Dir, key))
}
