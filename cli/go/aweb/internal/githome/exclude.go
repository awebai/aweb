// Package githome owns excluding private credential homes from Git.
package githome

import (
	"os"
	"path/filepath"
	"strings"
)

func Exclude(repoRoot, homeDir string) error {
	rel, err := filepath.Rel(canonicalPath(repoRoot), canonicalPath(homeDir))
	if err != nil {
		return err
	}
	rel = filepath.ToSlash(filepath.Clean(rel))
	if rel == "." || strings.HasPrefix(rel, "../") {
		return nil
	}
	gitignore := filepath.Join(repoRoot, ".gitignore")
	pattern := "/" + strings.TrimPrefix(rel, "/") + "/"
	content, err := os.ReadFile(gitignore)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, line := range strings.Split(string(content), "\n") {
		if strings.TrimSpace(line) == pattern {
			return nil
		}
	}
	prefix := ""
	if len(content) > 0 && !strings.HasSuffix(string(content), "\n") {
		prefix = "\n"
	}
	return os.WriteFile(gitignore, append(content, []byte(prefix+pattern+"\n")...), 0o644)
}

func canonicalPath(path string) string {
	clean := filepath.Clean(path)
	if actual, err := filepath.EvalSymlinks(clean); err == nil {
		return filepath.Clean(actual)
	}
	return clean
}
