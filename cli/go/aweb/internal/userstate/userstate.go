// Package userstate says where aweb keeps this user's own state.
package userstate

import (
	"os"
	"path/filepath"
)

// Dir is ~/.config/aw.
func Dir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "aw"), nil
}
