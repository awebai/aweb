//go:build unix

package main

import (
	"io/fs"
	"syscall"
)

// secondName reports whether the file has another name, a hard link, which may
// lie anywhere.
func secondName(info fs.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return !ok || stat.Nlink != 1
}
