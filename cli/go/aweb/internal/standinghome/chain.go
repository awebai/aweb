package standinghome

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/atomicfile"
)

// InstalledChainFile holds the home's installed ID chain (B9 §3.1).
const InstalledChainFile = "id-chain.json"

// maxChainBytes bounds an installed chain: at most eight certificates
// (docs/id-certificates.md §5), each far below this.
const maxChainBytes = 64 * 1024

// LoadInstalledChain returns the home's installed chain bundle, or nil when
// it has none. The file is read through the record reader, so a link, a
// special file or an oversized file refuses, and a file that fails the chain
// checks is an error, never an absent chain.
func LoadInstalledChain(root string) (map[string]any, error) {
	return loadChain(root, filepath.Join(root, InstalledChainFile))
}

// WriteSeatChain keeps the resident's public ID chain for its grant's seat at
// root, as the mint read it: whoever speaks by the grant verifies by it, at
// the registry, which person the resident answers to. It is beside the seat,
// since a client of an earlier release refuses a seat that holds a name it
// does not know (internal/olderclient). A resident with no chain has none.
func WriteSeatChain(root string, chain map[string]any) error {
	if chain == nil {
		return nil
	}
	data, err := awid.CanonicalJSONValue(chain)
	if err != nil {
		return err
	}
	return atomicfile.Write(SeatChainPath(root), []byte(data), 0o600)
}

// SeatChainPath is where WriteSeatChain keeps the chain.
func SeatChainPath(root string) string { return filepath.Clean(root) + "." + InstalledChainFile }

// LoadSeatChain returns what WriteSeatChain kept for the seat at root, or nil.
func LoadSeatChain(root string) (map[string]any, error) {
	return loadChain(root, SeatChainPath(root))
}

func loadChain(root, path string) (map[string]any, error) {
	data, err := readRecord(path, maxChainBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the installed chain of %s: %w", filepath.ToSlash(root), err)
	}
	bundle, err := awid.DecodeIDChainHeader(base64.RawURLEncoding.EncodeToString(data))
	if err != nil {
		return nil, fmt.Errorf("read the installed chain of %s: %w", filepath.ToSlash(root), err)
	}
	return bundle, nil
}
