//go:build windows

package awid

import "errors"

// The machine-shared status cache needs an owner and a mode this client can
// check, so on Windows there is none: every process reads for itself.
var errIDStatusFileUnsupported = errors.New("the shared status cache is not supported on Windows")

func readIDStatusFile(dir, path string) ([]byte, error) { return nil, errIDStatusFileUnsupported }

func writeIDStatusFile(dir, path string, raw []byte) error { return errIDStatusFileUnsupported }

func removeIDStatusFile(dir, path string) error { return errIDStatusFileUnsupported }
