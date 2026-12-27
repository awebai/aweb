//go:build !unix

package main

import "io/fs"

func secondName(fs.FileInfo) bool { return false }
