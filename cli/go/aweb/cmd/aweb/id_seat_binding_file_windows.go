//go:build windows

package main

import "errors"

// readSeatBindingFileBytes refuses on Windows: the file policy's ownership
// and no-follow checks have no equivalent here.
func readSeatBindingFileBytes(path string, limit int) ([]byte, error) {
	return nil, errors.New("seat-binding files are not supported on Windows")
}

func readSeatBindingPrivateFileBytes(path string, limit int) ([]byte, error) {
	return nil, errors.New("seat-binding files are not supported on Windows")
}
