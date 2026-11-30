package standinghome

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadInstalledChainIsAbsentWithoutAFile(t *testing.T) {
	root := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "home"))
	bundle, err := LoadInstalledChain(root)
	if err != nil || bundle != nil {
		t.Fatalf("a home with no chain file has no chain: %v, %v", bundle, err)
	}
}

// The installed chain is read through the record reader: an oversized or
// malformed file refuses, and is never an absent chain.
func TestLoadInstalledChainRefusesWhatTheRecordReaderRefuses(t *testing.T) {
	oversized := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "oversized"))
	writeFile(t, filepath.Join(oversized, InstalledChainFile), string(make([]byte, maxChainBytes+1)))
	if _, err := LoadInstalledChain(oversized); err == nil {
		t.Fatal("an oversized chain must refuse")
	}
	malformed := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "malformed"))
	writeFile(t, filepath.Join(malformed, InstalledChainFile), "{}")
	if _, err := LoadInstalledChain(malformed); err == nil {
		t.Fatal("a malformed chain must refuse")
	}
	linked := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "linked"))
	target := filepath.Join(canonicalTempDir(t), "elsewhere.json")
	writeFile(t, target, "{}")
	if err := os.Symlink(target, filepath.Join(linked, InstalledChainFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadInstalledChain(linked); err == nil {
		t.Fatal("a linked chain must refuse")
	}
}
