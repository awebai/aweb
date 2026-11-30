package standinghome

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/awebai/aw/aweb/awid"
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
	path := filepath.Join(root, InstalledChainFile)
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
