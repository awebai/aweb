//go:build unix

package releasepair

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/awebai/aw/aweb/internal/frameworkbundle"
)

// The staged pair's two entries.
const (
	Executable = "aweb"
	Framework  = "framework"
)

const unsafeModeBits = 0o4000 | 0o2000 | 0o020 | 0o002

type entry struct {
	name string // slash-separated, relative to the stage
	path string
	info os.FileInfo
}

// Archive writes the pair staged at stage, exactly the regular executable
// aweb and the directory framework/, as a gzip tar. Entries are in byte order
// of their paths, so a directory precedes its contents; files are 755 or 644
// by their owner execute bit, directories 755, with no owner and no time, so
// one stage always gives the same bytes. Anything but a directory or a
// regular file is refused.
func Archive(w io.Writer, stage string) error {
	names, err := readDirNames(stage)
	if err != nil {
		return err
	}
	if len(names) != 2 || names[0] != Executable || names[1] != Framework {
		return fmt.Errorf("the stage %s must hold exactly %s and %s/, and holds %q", stage, Executable, Framework, names)
	}
	entries, err := walk(stage)
	if err != nil {
		return err
	}
	if !entries[0].info.Mode().IsRegular() || !entries[1].info.IsDir() {
		return fmt.Errorf("the stage's %s must be a regular file and its %s a directory", Executable, Framework)
	}
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		header := &tar.Header{Name: e.name, Mode: 0o755, ModTime: time.Unix(0, 0), Format: tar.FormatPAX}
		if e.info.IsDir() {
			header.Typeflag = tar.TypeDir
			header.Name += "/"
		} else {
			header.Typeflag = tar.TypeReg
			header.Size = e.info.Size()
			if e.info.Mode().Perm()&0o100 == 0 {
				header.Mode = 0o644
			}
		}
		if err := tw.WriteHeader(header); err != nil {
			return err
		}
		if header.Typeflag == tar.TypeReg {
			if err := copyFile(tw, e); err != nil {
				return err
			}
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func readDirNames(dir string) ([]string, error) {
	listing, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(listing))
	for _, item := range listing {
		names = append(names, item.Name())
	}
	sort.Strings(names)
	return names, nil
}

// walk lists the stage by lstat, refusing anything but directories and
// regular files, in byte order of the slash-separated paths.
func walk(stage string) ([]entry, error) {
	var entries []entry
	var visit func(name string) error
	visit = func(name string) error {
		full := filepath.Join(stage, filepath.FromSlash(name))
		info, err := os.Lstat(full)
		if err != nil {
			return err
		}
		// A link is refused as a link before its mode is judged: a link's
		// own mode means nothing, and Linux always gives it rwxrwxrwx.
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symbolic link", name)
		}
		if unsafeStageMode(info.Mode()) {
			return fmt.Errorf("%s has unsafe mode %s (setuid, setgid, group write or other write)", name, info.Mode())
		}
		switch {
		case info.IsDir():
			entries = append(entries, entry{name: name, path: full, info: info})
			children, err := readDirNames(full)
			if err != nil {
				return err
			}
			for _, child := range children {
				if err := visit(name + "/" + child); err != nil {
					return err
				}
			}
		case info.Mode().IsRegular():
			entries = append(entries, entry{name: name, path: full, info: info})
		default:
			return fmt.Errorf("%s is neither a regular file nor a directory", name)
		}
		return nil
	}
	for _, name := range []string{Executable, Framework} {
		if err := visit(name); err != nil {
			return nil, err
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	return entries, nil
}

// unsafeStageMode reports a setuid, setgid, group-writable or other-writable
// mode, which the packager's archive check refuses (docs/design/aweb-cli.md
// section 2.8.1).
func unsafeStageMode(mode os.FileMode) bool {
	return mode&(os.ModeSetuid|os.ModeSetgid) != 0 || mode.Perm()&0o022 != 0
}

// copyFile copies exactly the walked size of e, from the entry the walk saw.
func copyFile(w io.Writer, e entry) error {
	file, err := os.OpenFile(e.path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, e.info) || info.Size() != e.info.Size() {
		return fmt.Errorf("%s changed or was replaced after the walk", e.name)
	}
	_, err = io.CopyN(w, file, e.info.Size())
	return err
}

// Install extracts the gzip tar archive into dest, which must not exist.
// Each entry is created exclusively, so a name the target filesystem already
// holds, a case or normalization twin included, is refused and never merged.
// Only directories and regular files with clean relative paths and safe modes
// are admitted, each after its directory. A refused install removes dest.
func Install(r io.Reader, dest string) (err error) {
	if err := os.Mkdir(dest, 0o755); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("the install destination %s already exists", dest)
		}
		return err
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(dest)
		}
	}()
	if err := os.Chmod(dest, 0o755); err != nil {
		return err
	}
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	top := map[string]bool{}
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if err := admitTopLevel(header, top); err != nil {
			return err
		}
		if err := installEntry(tr, header, dest); err != nil {
			return err
		}
	}
	if !top[Executable] || !top[Framework] {
		return fmt.Errorf("the archive must hold exactly %s and %s/", Executable, Framework)
	}
	return nil
}

// admitTopLevel admits only the pair at the top of the archive: the regular
// executable and the framework directory, and records which it saw.
func admitTopLevel(header *tar.Header, top map[string]bool) error {
	name := strings.TrimSuffix(header.Name, "/")
	if strings.Contains(name, "/") {
		return nil
	}
	switch {
	case name == Executable && header.Typeflag == tar.TypeReg:
	case name == Framework && header.Typeflag == tar.TypeDir:
	default:
		return fmt.Errorf("the archive entry %q is not the pair's regular %s or directory %s/", header.Name, Executable, Framework)
	}
	top[name] = true
	return nil
}

func installEntry(tr *tar.Reader, header *tar.Header, dest string) error {
	name := strings.TrimSuffix(header.Name, "/")
	if !cleanRelative(name) {
		return fmt.Errorf("the archive entry %q is not a clean relative path", header.Name)
	}
	if header.Mode&unsafeModeBits != 0 {
		return fmt.Errorf("the archive entry %s has unsafe mode %o", name, header.Mode&0o7777)
	}
	full := filepath.Join(dest, filepath.FromSlash(name))
	switch header.Typeflag {
	case tar.TypeDir:
		if err := os.Mkdir(full, 0o700); err != nil {
			return exclusiveFailure(name, err)
		}
		return os.Chmod(full, 0o755)
	case tar.TypeReg:
		file, err := os.OpenFile(full, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			return exclusiveFailure(name, err)
		}
		_, copyErr := io.CopyN(file, tr, header.Size)
		if closeErr := file.Close(); copyErr == nil {
			copyErr = closeErr
		}
		if copyErr != nil {
			return fmt.Errorf("write %s: %w", name, copyErr)
		}
		mode := os.FileMode(0o644)
		if header.Mode&0o100 != 0 {
			mode = 0o755
		}
		return os.Chmod(full, mode)
	default:
		return fmt.Errorf("the archive entry %s is neither a regular file nor a directory", name)
	}
}

func exclusiveFailure(name string, err error) error {
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("the archive entry %s already exists on the target filesystem, so it is not merged", name)
	}
	return fmt.Errorf("create %s: %w", name, err)
}

func cleanRelative(name string) bool {
	if name == "" || !utf8.ValidString(name) || strings.ContainsRune(name, 0) || path.IsAbs(name) {
		return false
	}
	for _, segment := range strings.Split(name, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

// InstallVerified installs the archive into dest and requires its extracted
// framework/ to digest, by the verifier's own walk, to bundleSHA256: the round
// trip the release binding depends on. A bundle that does not is removed.
func InstallVerified(r io.Reader, dest, bundleSHA256 string) (err error) {
	if err := Install(r, dest); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(dest)
		}
	}()
	digest, err := frameworkbundle.Digest(filepath.Join(dest, Framework))
	if err != nil {
		return err
	}
	if digest != bundleSHA256 {
		return fmt.Errorf("the installed %s/ digests to %s, which does not equal the bound %s", Framework, digest, bundleSHA256)
	}
	return nil
}
