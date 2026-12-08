// Package localcustody shares the protected founder-file custody rule.
package localcustody

import (
	"github.com/awebai/aw/aweb/internal/pathpreflight"
	"os"
)

type Error struct{ Code, Message string }

func (e *Error) Error() string           { return e.Code + ": " + e.Message }
func refusal(code, message string) error { return &Error{Code: code, Message: message} }

func Check(path string, directory bool) error {
	if !directory {
		if err := pathpreflight.PreflightFile(path, "founder custody", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
			return err
		}
	}
	if directory {
		if err := pathpreflight.PreflightDir(path, "founder custody", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
			return err
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0077 != 0 {
		return refusal("custody_not_private", "Founder custody must be accessible only to its owner; fix the selected file or directory permissions.")
	}
	return checkOwner(path, info)
}
