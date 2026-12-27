//go:build unix

package frameworkbundle

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"syscall"
	"unicode/utf8"

	"github.com/awebai/aw/aweb/internal/privategroup"
)

// unsafeModeBits are refused on every bundle file and directory: setuid,
// setgid, group write and other write.
const unsafeModeBits = os.ModeSetuid | os.ModeSetgid | 0o020 | 0o002

// entry is one walked file or directory, with the identity its later open
// must match.
type entry struct {
	path string // relative to the bundle root, separated by /
	dir  bool
	stat syscall.Stat_t
}

// Verify proves the bundle of launcher against binding before any byte of it
// runs: the binding, the layout, the link-free shape, the ownership and
// permission rule up to /, then the digest.
func Verify(binding Binding, launcher string) (Proof, error) {
	if err := binding.Check(); err != nil {
		return Proof{}, err
	}
	root, err := checkLayout(launcher)
	if err != nil {
		return Proof{}, err
	}
	digest, err := Digest(root)
	if err != nil {
		return Proof{}, err
	}
	if digest != binding.BundleSHA256 {
		return Proof{}, refuse(StepDigest, "the bundle at %s digests to %s, which does not equal the bound %s", root, digest, binding.BundleSHA256)
	}
	return Proof{Launcher: launcher, Root: root, Digest: digest}, nil
}

// checkLayout admits an absolute canonical path to a regular executable named
// LauncherName, and returns its directory as the bundle root.
func checkLayout(launcher string) (string, error) {
	if !filepath.IsAbs(launcher) {
		return "", refuse(StepLayout, "the launcher %q is not an absolute path", launcher)
	}
	if filepath.Base(launcher) != LauncherName {
		return "", refuse(StepLayout, "the launcher %s is not named %s", launcher, LauncherName)
	}
	info, err := os.Lstat(launcher)
	if errors.Is(err, fs.ErrNotExist) {
		return "", refuse(StepLayout, "the launcher %s does not exist", launcher)
	}
	if err != nil {
		return "", refuse(StepLayout, "the launcher %s cannot be read: %v", launcher, err)
	}
	canonical, err := filepath.EvalSymlinks(launcher)
	if err != nil {
		return "", refuse(StepLayout, "the launcher %s cannot be resolved: %v", launcher, err)
	}
	if canonical != filepath.Clean(launcher) {
		return "", refuse(StepLayout, "the launcher %s is not its canonical path %s", launcher, canonical)
	}
	if !info.Mode().IsRegular() {
		return "", refuse(StepLayout, "the launcher %s is not a regular file", launcher)
	}
	if info.Mode().Perm()&0o100 == 0 {
		return "", refuse(StepLayout, "the launcher %s is not executable by its owner", launcher)
	}
	return filepath.Dir(canonical), nil
}

// Digest walks the bundle at root, applies the ownership and permission rule
// to every entry and controlling directory, and returns its bundle digest.
func Digest(root string) (string, error) {
	euid := uint32(os.Geteuid())
	if err := checkControllingDirectories(root, euid); err != nil {
		return "", err
	}
	entries, err := walk(root)
	if err != nil {
		return "", err
	}
	if err := checkEntries(entries, euid); err != nil {
		return "", err
	}
	return digestEntries(root, entries)
}

// walk lstats every entry under root, refusing links, other special entries,
// .git at any depth and empty directories. The root itself is the first entry.
func walk(root string) ([]entry, error) {
	var top syscall.Stat_t
	if err := syscall.Lstat(root, &top); err != nil {
		return nil, refuse(StepShape, "the bundle root %s cannot be read: %v", root, err)
	}
	if top.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return nil, refuse(StepShape, "the bundle root %s is not a directory", root)
	}
	entries := []entry{{path: "", dir: true, stat: top}}
	var visit func(relative string) error
	visit = func(relative string) error {
		names, err := readNames(filepath.Join(root, filepath.FromSlash(relative)))
		if err != nil {
			return refuse(StepShape, "%s cannot be listed: %v", display(relative), err)
		}
		if len(names) == 0 {
			return refuse(StepShape, "%s is an empty directory", display(relative))
		}
		for _, name := range names {
			path := name
			if relative != "" {
				path = relative + "/" + name
			}
			if !utf8.ValidString(path) {
				return refuse(StepShape, "%q is not valid UTF-8", path)
			}
			if name == ".git" {
				return refuse(StepShape, "%s is a .git entry", path)
			}
			var stat syscall.Stat_t
			if err := syscall.Lstat(filepath.Join(root, filepath.FromSlash(path)), &stat); err != nil {
				return refuse(StepShape, "%s cannot be read: %v", path, err)
			}
			switch stat.Mode & syscall.S_IFMT {
			case syscall.S_IFLNK:
				return refuse(StepShape, "%s is a symbolic link", path)
			case syscall.S_IFDIR:
				entries = append(entries, entry{path: path, dir: true, stat: stat})
				if err := visit(path); err != nil {
					return err
				}
			case syscall.S_IFREG:
				entries = append(entries, entry{path: path, stat: stat})
			default:
				return refuse(StepShape, "%s is neither a regular file nor a directory", path)
			}
		}
		return nil
	}
	if err := visit(""); err != nil {
		return nil, err
	}
	return entries, nil
}

func readNames(dir string) ([]string, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Readdirnames(-1)
}

func display(relative string) string {
	if relative == "" {
		return "the bundle root"
	}
	return relative
}

// checkEntries applies the ownership and permission rule to every walked
// entry: owned by the operator or root, and no unsafe mode bit.
func checkEntries(entries []entry, euid uint32) error {
	for _, e := range entries {
		if e.stat.Uid != euid && e.stat.Uid != 0 {
			return refuse(StepOwnership, "%s is owned by uid %d, neither the operator (uid %d) nor root", display(e.path), e.stat.Uid, euid)
		}
		if mode := fileMode(e.stat); mode&unsafeModeBits != 0 {
			return refuse(StepOwnership, "%s has unsafe mode %s (setuid, setgid, group write or other write)", display(e.path), mode)
		}
	}
	return nil
}

// checkControllingDirectories applies the ownership rule to every directory
// above root, to /: owned by the operator or root, and writable by neither
// group nor others, sticky or not.
func checkControllingDirectories(root string, euid uint32) error {
	return eachControllingDirectory(root, func(dir string, stat syscall.Stat_t) error {
		return checkControllingDirectory(dir, stat, euid)
	})
}

// eachControllingDirectory calls check with every directory above root, to /.
func eachControllingDirectory(root string, check func(dir string, stat syscall.Stat_t) error) error {
	for dir := filepath.Dir(root); ; dir = filepath.Dir(dir) {
		var stat syscall.Stat_t
		if err := syscall.Lstat(dir, &stat); err != nil {
			return refuse(StepOwnership, "the controlling directory %s cannot be read: %v", dir, err)
		}
		if err := check(dir, stat); err != nil {
			return err
		}
		if dir == filepath.Dir(dir) {
			return nil
		}
	}
}

// checkControllingDirectory applies the ownership rule to one directory.
func checkControllingDirectory(dir string, stat syscall.Stat_t, euid uint32) error {
	return checkControllingDirectoryOn(runtime.GOOS, dir, stat, euid)
}

// checkControllingDirectoryOn is checkControllingDirectory on goos, where a
// Linux directory's group write is excused when its group is proven to be
// the operator's alone (excuseOwnGroup).
func checkControllingDirectoryOn(goos, dir string, stat syscall.Stat_t, euid uint32) error {
	if stat.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return refuse(StepOwnership, "the controlling directory %s is not a directory", dir)
	}
	if stat.Uid != euid && stat.Uid != 0 {
		return refuse(StepOwnership, "the controlling directory %s is owned by uid %d, neither the operator (uid %d) nor root", dir, stat.Uid, euid)
	}
	mode, why := excuseOwnGroup(goos, stat, euid, uint32(stat.Mode))
	switch refused := mode & 0o022; {
	case refused == 0o020 && why != "":
		return refuse(StepOwnership, "the controlling directory %s is writable by another user (mode %s): %s", dir, fileMode(stat), why)
	case refused != 0:
		return refuse(StepOwnership, "the controlling directory %s is writable by another user (mode %s)", dir, fileMode(stat))
	}
	return nil
}

// privateGroupProof proves a group the operator's alone; the tests replace it.
var privateGroupProof = privategroup.Prove

// excuseOwnGroup clears a directory's group write on Linux when its group is
// proven to hold no member but the operator (internal/privategroup): such a
// group adds no writer the rule does not already trust, as macOS's admin
// group adds only those who can become root. It never excuses others'
// write, a file's mode or another owner. When the group is not proven, the
// mode is kept and why is said.
func excuseOwnGroup(goos string, stat syscall.Stat_t, euid uint32, mode uint32) (uint32, string) {
	if goos != "linux" || mode&syscall.S_IWGRP == 0 {
		return mode, ""
	}
	proof := privateGroupProof(stat.Gid, euid)
	if proof.OK {
		return mode &^ syscall.S_IWGRP, ""
	}
	return mode, fmt.Sprintf("its group (gid %d) is not one only you are in: %s", stat.Gid, proof.Reason)
}

// digestEntries hashes the walked files in path byte order, opening each
// without following a link and refusing one that is no longer the walked
// entry.
func digestEntries(root string, entries []entry) (string, error) {
	var files []entry
	for _, e := range entries {
		if !e.dir {
			files = append(files, e)
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
	f := newFramer()
	for _, e := range files {
		if err := frameEntry(f, root, e); err != nil {
			return "", err
		}
	}
	return f.sum(), nil
}

func frameEntry(f *framer, root string, e entry) error {
	fd, err := syscall.Open(filepath.Join(root, filepath.FromSlash(e.path)), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return refuse(StepDigest, "%s is no longer the walked entry: %v", e.path, err)
	}
	file := os.NewFile(uintptr(fd), e.path)
	defer file.Close()
	var opened syscall.Stat_t
	if err := syscall.Fstat(fd, &opened); err != nil {
		return refuse(StepDigest, "%s cannot be read: %v", e.path, err)
	}
	if opened.Dev != e.stat.Dev || opened.Ino != e.stat.Ino || opened.Size != e.stat.Size || opened.Mode != e.stat.Mode {
		return refuse(StepDigest, "%s changed or was replaced after the walk", e.path)
	}
	if err := f.file(e.path, opened.Mode&0o100 != 0, opened.Size, file); err != nil {
		return refuse(StepDigest, "%s changed while it was read: %v", e.path, err)
	}
	return nil
}

// fileMode is a stat's permission and special bits as an os.FileMode.
func fileMode(stat syscall.Stat_t) os.FileMode {
	mode := os.FileMode(stat.Mode & 0o777)
	if stat.Mode&syscall.S_ISUID != 0 {
		mode |= os.ModeSetuid
	}
	if stat.Mode&syscall.S_ISGID != 0 {
		mode |= os.ModeSetgid
	}
	if stat.Mode&syscall.S_ISVTX != 0 {
		mode |= os.ModeSticky
	}
	return mode
}
