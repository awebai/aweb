package standinghome

import (
	"os"
	"path/filepath"
	"testing"
)

// Two readers that move a name out of a home at once both end with it
// beside the home: one that finds the home's copy gone, moved by the other
// between its look and its own move, has nothing left to do.
func TestMovingBesideAHomeByTwoReadersAtOnce(t *testing.T) {
	root := filepath.Join(t.TempDir(), "home")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	const name, record = "kept.json", "the record\n"
	if err := os.WriteFile(filepath.Join(root, name), []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
	valid := func(data []byte) bool { return string(data) == record }
	// The first reader has seen the home's copy; the second moves it whole
	// before the first makes its own move.
	var other error
	beforeBesideLink = func() {
		beforeBesideLink = nil
		other = MoveBeside(root, name, valid)
	}
	t.Cleanup(func() { beforeBesideLink = nil })
	if err := MoveBeside(root, name, valid); err != nil || other != nil {
		t.Fatalf("two readers at once: %v, and the one that moved it: %v", err, other)
	}
	if data, err := os.ReadFile(BesidePath(root, name)); err != nil || string(data) != record {
		t.Fatalf("beside the home: %q, %v", data, err)
	}
	if _, err := os.Lstat(filepath.Join(root, name)); !os.IsNotExist(err) {
		t.Fatalf("the home still holds it: %v", err)
	}
}
