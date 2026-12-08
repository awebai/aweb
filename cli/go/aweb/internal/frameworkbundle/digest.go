package frameworkbundle

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"sort"
	"strconv"
)

// DigestPrefix starts every bundle digest: framework.bundle_sha256 is
// "sha256-" and 64 lowercase hexadecimal digits.
const DigestPrefix = "sha256-"

// File is one regular file of a bundle, by its path relative to the bundle
// root.
type File struct {
	Path       string
	Executable bool
	Content    []byte
}

// framer is the digest stream of section 2.8.1: for each file in order, F,
// the path, the mode, the decimal byte count and the content, each followed by
// one NUL byte.
type framer struct {
	hash hash.Hash
}

func newFramer() *framer {
	return &framer{hash: sha256.New()}
}

// file frames one file. content must yield exactly size bytes.
func (f *framer) file(path string, executable bool, size int64, content io.Reader) error {
	mode := "644"
	if executable {
		mode = "755"
	}
	for _, field := range []string{"F", path, mode, strconv.FormatInt(size, 10)} {
		f.hash.Write([]byte(field))
		f.hash.Write([]byte{0})
	}
	written, err := io.Copy(f.hash, io.LimitReader(content, size))
	if err != nil {
		return err
	}
	if written != size {
		return fmt.Errorf("%s ended after %d of its %d bytes", path, written, size)
	}
	f.hash.Write([]byte{0})
	return nil
}

func (f *framer) sum() string {
	return DigestPrefix + hex.EncodeToString(f.hash.Sum(nil))
}

// sortFiles orders files by the bytes of the full relative path, which is Go's
// string order.
func sortFiles(files []File) {
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
}

// frame is the digest of files held in memory, in path byte order.
func frame(files []File) string {
	sorted := append([]File(nil), files...)
	sortFiles(sorted)
	return frameInOrder(sorted)
}

func frameInOrder(files []File) string {
	f := newFramer()
	for _, file := range files {
		// Writing to a hash cannot fail, and a bytes.Reader yields exactly
		// its length.
		_ = f.file(file.Path, file.Executable, int64(len(file.Content)), bytes.NewReader(file.Content))
	}
	return f.sum()
}
