package registrysel

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The clean client has no registry of its own choosing (aweb-cli.md §3): no
// source file in this module names the old product's registry host except the
// one constant that exists to refuse it.
func TestNoSourceNamesTheOldRegistryButTheRefusal(t *testing.T) {
	root := filepath.Join("..", "..")
	allowed := filepath.Join("internal", "registrysel", "registrysel.go") + `:const FrozenOrigin = "https://api.awid.ai"`
	var found []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		for _, line := range strings.Split(string(body), "\n") {
			if !strings.Contains(line, "awid.ai") {
				continue
			}
			if rel+":"+strings.TrimSpace(line) != allowed {
				found = append(found, rel+": "+strings.TrimSpace(line))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) > 0 {
		t.Fatalf("the old registry is named outside its refusal:\n%s", strings.Join(found, "\n"))
	}
	if !Frozen(FrozenOrigin) {
		t.Fatal("FrozenOrigin is not refused")
	}
}
