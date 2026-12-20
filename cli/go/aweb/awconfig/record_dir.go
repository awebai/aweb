package awconfig

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// recordDir reads a store directory of an identity home as the home's record
// readers do: no existing component of the path is a link, a record is a
// regular file, and the file opened is the one inspected. A directory opens
// only to list it. An absent record is os.ErrNotExist, as with os.DirFS.
type recordDir string

func (dir recordDir) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	path := filepath.Join(string(dir), filepath.FromSlash(name))
	if err := preflightIdentityDir(filepath.Dir(path), "record directory"); err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if before.IsDir() {
		err = preflightIdentityDir(path, "record directory")
	} else {
		err = preflightIdentityFile(path, "record")
	}
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	if !os.SameFile(before, opened) {
		file.Close()
		return nil, &fs.PathError{Op: "open", Path: name, Err: fmt.Errorf("%s changed while it was opened", filepath.ToSlash(path))}
	}
	return file, nil
}
