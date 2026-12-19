//go:build !unix

package localdrafts

// Dir refuses: this system has no runtime folder private to the user.
func Dir() (string, error) { return "", ErrUnsupported }
