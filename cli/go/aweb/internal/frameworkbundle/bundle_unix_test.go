//go:build unix

package frameworkbundle

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// canonicalTempDir is a fresh directory, by its canonical path, under the
// user's cache directory. The ownership rule refuses a sticky, world-writable
// controlling directory such as /tmp, where t.TempDir often lives, so fixtures
// that must pass the rule live under a chain the operator and root own.
func canonicalTempDir(t *testing.T) string {
	t.Helper()
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(cache, "aweb-frameworkbundle-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err == nil && info.IsDir() {
				_ = os.Chmod(path, 0o755)
			}
			return nil
		})
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("remove %s: %v", dir, err)
		}
	})
	canonical, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkControllingDirectories(filepath.Join(canonical, "framework"), uint32(os.Geteuid())); err != nil {
		t.Fatalf("the fixture's own chain fails the ownership rule: %v", err)
	}
	return canonical
}

// writeBundle writes the vector tree under parent/framework with explicit
// modes (0755 directories, 0755 or 0644 files), whatever the umask.
func writeBundle(t *testing.T, parent string, tree []vectorFile) string {
	t.Helper()
	root := filepath.Join(parent, "framework")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	chmod(t, root, 0o755)
	for _, entry := range tree {
		path := filepath.Join(root, filepath.FromSlash(entry.Path))
		for dir := filepath.Dir(path); dir != root; dir = filepath.Dir(dir) {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			chmod(t, dir, 0o755)
		}
		mode := os.FileMode(0o644)
		if entry.Executable {
			mode = 0o755
		}
		if err := os.WriteFile(path, []byte(entry.ContentUTF8), mode); err != nil {
			t.Fatal(err)
		}
		chmod(t, path, mode)
	}
	return root
}

func chmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func refusalStep(t *testing.T, err error) string {
	t.Helper()
	var refusal *Refusal
	if !errors.As(err, &refusal) {
		t.Fatalf("error %v (%T) is not a *Refusal", err, err)
	}
	return refusal.Step
}

func wantRefusal(t *testing.T, err error, step, detail string) {
	t.Helper()
	if err == nil {
		t.Fatalf("not refused; want a refusal at step %s", step)
	}
	if got := refusalStep(t, err); got != step {
		t.Fatalf("refused at step %s (%v), want %s", got, err, step)
	}
	if !strings.Contains(err.Error(), detail) {
		t.Fatalf("refusal %q does not name %q", err, detail)
	}
}

func TestDigestOfAWrittenBundleIsTheVectors(t *testing.T) {
	vector := loadDigestVector(t)
	root := writeBundle(t, canonicalTempDir(t), vector.Tree)
	got, err := Digest(root)
	if err != nil {
		t.Fatal(err)
	}
	if got != vector.Expected {
		t.Fatalf("Digest = %s, want %s", got, vector.Expected)
	}
}

// The case and normalization pairs need a target that holds both names; they
// belong to extraction, which refuses them where it cannot.
func TestDigestOfEachWrittenControl(t *testing.T) {
	vector := loadDigestVector(t)
	for _, name := range []string{"one byte added", "execute bit cleared", "file added", "file renamed"} {
		control := vector.control(t, name)
		t.Run(name, func(t *testing.T) {
			root := writeBundle(t, canonicalTempDir(t), applyControl(vector.Tree, control))
			got, err := Digest(root)
			if err != nil {
				t.Fatal(err)
			}
			if got != control.Expected {
				t.Fatalf("Digest = %s, want %s", got, control.Expected)
			}
		})
	}
}

func TestDigestRefusesEachShapeControl(t *testing.T) {
	vector := loadDigestVector(t)
	cases := []struct {
		control string
		make    func(t *testing.T, root string)
		detail  string
	}{
		{"link inside the tree", func(t *testing.T, root string) {
			link := vector.control(t, "link inside the tree").Link
			if err := os.Symlink(link.Target, filepath.Join(root, filepath.FromSlash(link.Path))); err != nil {
				t.Fatal(err)
			}
		}, "lib/l is a symbolic link"},
		{"link leaving the tree", func(t *testing.T, root string) {
			link := vector.control(t, "link leaving the tree").Link
			if err := os.Symlink(link.Target, filepath.Join(root, filepath.FromSlash(link.Path))); err != nil {
				t.Fatal(err)
			}
		}, "lib/out is a symbolic link"},
		{".git below the root", func(t *testing.T, root string) {
			dir := filepath.Join(root, filepath.FromSlash(vector.control(t, ".git below the root").Directory))
			if err := os.Mkdir(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "HEAD"), []byte("ref\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, "lib/.git is a .git entry"},
		{"empty directory", func(t *testing.T, root string) {
			if err := os.Mkdir(filepath.Join(root, filepath.FromSlash(vector.control(t, "empty directory").Directory)), 0o755); err != nil {
				t.Fatal(err)
			}
		}, "lib/hollow is an empty directory"},
		{"named pipe", func(t *testing.T, root string) {
			if err := syscall.Mkfifo(filepath.Join(root, filepath.FromSlash(vector.control(t, "named pipe").Fifo)), 0o644); err != nil {
				t.Fatal(err)
			}
		}, "lib/p is neither a regular file nor a directory"},
	}
	for _, tc := range cases {
		t.Run(tc.control, func(t *testing.T) {
			root := writeBundle(t, canonicalTempDir(t), vector.Tree)
			if _, err := Digest(root); err != nil {
				t.Fatalf("the bundle before the control: %v", err)
			}
			tc.make(t, root)
			_, err := Digest(root)
			wantRefusal(t, err, StepShape, tc.detail)
		})
	}
}

func TestDigestRefusesAnEntryReplacedAfterTheWalk(t *testing.T) {
	vector := loadDigestVector(t)
	root := writeBundle(t, canonicalTempDir(t), vector.Tree)
	replaced := vector.control(t, "entry replaced after preflight").Replace
	entries, err := walk(root)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, filepath.FromSlash(replaced))
	staged := target + ".next"
	if err := os.WriteFile(staged, []byte("console.log(\"oats\");\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	chmod(t, staged, 0o755)
	if err := os.Rename(staged, target); err != nil {
		t.Fatal(err)
	}
	_, err = digestEntries(root, entries)
	wantRefusal(t, err, StepDigest, replaced+" changed or was replaced")
}

// A file appended in place keeps its device, inode and mode; only its size
// shows the change, and the walked prefix must not be hashed in its place.
func TestDigestRefusesAnEntryAppendedInPlaceAfterTheWalk(t *testing.T) {
	vector := loadDigestVector(t)
	root := writeBundle(t, canonicalTempDir(t), vector.Tree)
	entries, err := walk(root)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "bin", "oats.mjs")
	before, err := os.Lstat(target)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("process.exit(7);\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	after, err := os.Lstat(target)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) || before.Mode() != after.Mode() {
		t.Fatal("the append replaced the file instead of extending it in place")
	}
	_, err = digestEntries(root, entries)
	wantRefusal(t, err, StepDigest, "bin/oats.mjs changed or was replaced")
}

// A setuid bit added after the walk keeps the inode, the size and the owner
// execute bit the digest hashes; only the opened mode shows it, so the walked
// ownership check cannot be relied on for it.
func TestDigestRefusesAnEntryWhoseModeChangedAfterTheWalk(t *testing.T) {
	vector := loadDigestVector(t)
	root := writeBundle(t, canonicalTempDir(t), vector.Tree)
	entries, err := walk(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkEntries(entries, uint32(os.Geteuid())); err != nil {
		t.Fatal(err)
	}
	chmod(t, filepath.Join(root, "bin", "oats.mjs"), 0o755|os.ModeSetuid)
	_, err = digestEntries(root, entries)
	wantRefusal(t, err, StepDigest, "bin/oats.mjs changed or was replaced")
}

func TestDigestRefusesAnEntryReplacedByALinkAfterTheWalk(t *testing.T) {
	vector := loadDigestVector(t)
	root := writeBundle(t, canonicalTempDir(t), vector.Tree)
	entries, err := walk(root)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "bin", "oats.mjs")
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "a-c"), target); err != nil {
		t.Fatal(err)
	}
	_, err = digestEntries(root, entries)
	wantRefusal(t, err, StepDigest, "bin/oats.mjs is no longer the walked entry")
}

// Each unsafe mode alone is refused by the ownership rule, although the digest
// of the bytes, which hashes only the owner execute bit, is unchanged.
func TestDigestRefusesEachUnsafeModeWithTheBytesUnchanged(t *testing.T) {
	vector := loadDigestVector(t)
	control := vector.control(t, "unsafe modes with the digest unchanged")
	bits := map[string]os.FileMode{
		"setuid":      os.ModeSetuid,
		"setgid":      os.ModeSetgid,
		"group write": 0o020,
		"other write": 0o002,
	}
	if len(control.Modes) != 4 {
		t.Fatalf("control modes %v", control.Modes)
	}
	for _, change := range control.Modes {
		t.Run(change.Add+" on "+change.Path, func(t *testing.T) {
			root := writeBundle(t, canonicalTempDir(t), vector.Tree)
			path := filepath.Join(root, filepath.FromSlash(strings.TrimSuffix(change.Path, "/")))
			info, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			bit, ok := bits[change.Add]
			if !ok {
				t.Fatalf("unknown mode %q", change.Add)
			}
			chmod(t, path, info.Mode().Perm()|bit)
			entries, err := walk(root)
			if err != nil {
				t.Fatal(err)
			}
			bytesDigest, err := digestEntries(root, entries)
			if err != nil {
				t.Fatal(err)
			}
			if bytesDigest != control.DigestOfTheBytes {
				t.Fatalf("digest of the bytes = %s, want %s", bytesDigest, control.DigestOfTheBytes)
			}
			_, err = Digest(root)
			wantRefusal(t, err, StepOwnership, strings.TrimSuffix(change.Path, "/")+" has unsafe mode")
		})
	}
}

func TestDigestRefusesAnEntryOwnedByAnotherUser(t *testing.T) {
	vector := loadDigestVector(t)
	root := writeBundle(t, canonicalTempDir(t), vector.Tree)
	entries, err := walk(root)
	if err != nil {
		t.Fatal(err)
	}
	other := uint32(os.Geteuid()) + 1
	err = checkEntries(entries, other)
	wantRefusal(t, err, StepOwnership, "is owned by uid")
}

func TestControllingDirectoriesOwnedByRootPass(t *testing.T) {
	// Every directory of /private/var (or /usr on Linux) is root's, so it passes
	// for any operator.
	for _, dir := range []string{"/private/var", "/usr"} {
		if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
			continue
		}
		if err := checkControllingDirectories(filepath.Join(dir, "bundle"), uint32(os.Geteuid())+1); err != nil {
			t.Fatalf("%s: %v", dir, err)
		}
		return
	}
	t.Skip("no root-owned directory chain on this host")
}

func TestDigestRefusesAControllingDirectoryOwnedByAnotherUser(t *testing.T) {
	parent := canonicalTempDir(t)
	err := checkControllingDirectories(filepath.Join(parent, "framework"), uint32(os.Geteuid())+1)
	wantRefusal(t, err, StepOwnership, "is owned by uid")
}

func TestDigestRefusesAWritableControllingDirectory(t *testing.T) {
	vector := loadDigestVector(t)
	cases := []struct {
		name string
		mode os.FileMode
	}{
		{"group write", 0o775},
		{"other write", 0o757},
		{"sticky and world writable", 0o777 | os.ModeSticky},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parent := filepath.Join(canonicalTempDir(t), "release")
			if err := os.Mkdir(parent, 0o755); err != nil {
				t.Fatal(err)
			}
			root := writeBundle(t, parent, vector.Tree)
			if _, err := Digest(root); err != nil {
				t.Fatalf("the bundle before the change: %v", err)
			}
			chmod(t, parent, tc.mode)
			t.Cleanup(func() { _ = os.Chmod(parent, 0o755) })
			notPrivate(t, parent)
			_, err := Digest(root)
			wantRefusal(t, err, StepOwnership, parent+" is writable by another user")
		})
	}
	t.Run("group write, the operator's private group", func(t *testing.T) {
		parent := filepath.Join(canonicalTempDir(t), "release")
		if err := os.Mkdir(parent, 0o755); err != nil {
			t.Fatal(err)
		}
		root := writeBundle(t, parent, vector.Tree)
		chmod(t, parent, 0o775)
		t.Cleanup(func() { _ = os.Chmod(parent, 0o755) })
		private(t, parent)
		_, err := Digest(root)
		wantPrivateGroupAnswer(t, err, StepOwnership, parent)
	})
}

func validBinding(digest string) Binding {
	return Binding{
		SourceRevision:   strings.Repeat("a", 40),
		SourceTree:       strings.Repeat("b", 40),
		ComponentVersion: "1.32.0",
		BundleSHA256:     digest,
	}
}

func TestVerifyAcceptsTheBoundBundle(t *testing.T) {
	vector := loadDigestVector(t)
	root := writeBundle(t, canonicalTempDir(t), vector.Tree)
	launcher := filepath.Join(root, LauncherName)
	proof, err := Verify(validBinding(vector.Expected), launcher)
	if err != nil {
		t.Fatal(err)
	}
	if proof.Launcher != launcher || proof.Root != root || proof.Digest != vector.Expected {
		t.Fatalf("proof %+v", proof)
	}
}

func TestVerifyRefusesAnInvalidBinding(t *testing.T) {
	vector := loadDigestVector(t)
	root := writeBundle(t, canonicalTempDir(t), vector.Tree)
	launcher := filepath.Join(root, LauncherName)
	cases := []struct {
		name   string
		mutate func(*Binding)
		field  string
	}{
		{"no binding", func(b *Binding) { *b = Binding{} }, "framework.source_revision"},
		{"short revision", func(b *Binding) { b.SourceRevision = "abc123" }, "framework.source_revision"},
		{"uppercase tree", func(b *Binding) { b.SourceTree = strings.Repeat("B", 40) }, "framework.source_tree"},
		{"empty component version", func(b *Binding) { b.ComponentVersion = "" }, "framework.component_version"},
		{"spaced component version", func(b *Binding) { b.ComponentVersion = " 1.32.0" }, "framework.component_version"},
		{"digest without prefix", func(b *Binding) { b.BundleSHA256 = strings.TrimPrefix(vector.Expected, DigestPrefix) }, "framework.bundle_sha256"},
		{"short digest", func(b *Binding) { b.BundleSHA256 = DigestPrefix + "1a41" }, "framework.bundle_sha256"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			binding := validBinding(vector.Expected)
			tc.mutate(&binding)
			_, err := Verify(binding, launcher)
			wantRefusal(t, err, StepBinding, tc.field)
		})
	}
}

func TestVerifyRefusesALauncherOutsideTheLayout(t *testing.T) {
	vector := loadDigestVector(t)
	cases := []struct {
		name     string
		launcher func(t *testing.T, root string) string
		detail   string
	}{
		{"relative path", func(t *testing.T, root string) string { return "framework/" + LauncherName }, "is not an absolute path"},
		{"missing bundle", func(t *testing.T, root string) string {
			if err := os.RemoveAll(root); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(root, LauncherName)
		}, "does not exist"},
		{"another name", func(t *testing.T, root string) string { return filepath.Join(root, "bin", "oats.mjs") }, "is not named " + LauncherName},
		{"not executable", func(t *testing.T, root string) string {
			chmod(t, filepath.Join(root, LauncherName), 0o644)
			return filepath.Join(root, LauncherName)
		}, "is not executable"},
		{"not a regular file", func(t *testing.T, root string) string {
			path := filepath.Join(root, LauncherName)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0o755); err != nil {
				t.Fatal(err)
			}
			return path
		}, "is not a regular file"},
		{"reached through a link", func(t *testing.T, root string) string {
			alias := filepath.Join(filepath.Dir(root), "alias")
			if err := os.Symlink(root, alias); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(alias, LauncherName)
		}, "is not its canonical path"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := writeBundle(t, canonicalTempDir(t), vector.Tree)
			_, err := Verify(validBinding(vector.Expected), tc.launcher(t, root))
			wantRefusal(t, err, StepLayout, tc.detail)
		})
	}
}

func TestVerifyRefusesABundleOtherThanTheBoundOne(t *testing.T) {
	vector := loadDigestVector(t)
	root := writeBundle(t, canonicalTempDir(t), applyControl(vector.Tree, vector.control(t, "one byte added")))
	_, err := Verify(validBinding(vector.Expected), filepath.Join(root, LauncherName))
	wantRefusal(t, err, StepDigest, "does not equal the bound "+vector.Expected)
}

func TestVerifyRefusesAnAlteredLauncherAndAnAlteredDependency(t *testing.T) {
	vector := loadDigestVector(t)
	for _, path := range []string{LauncherName, "bin/oats.mjs"} {
		t.Run(path, func(t *testing.T) {
			root := writeBundle(t, canonicalTempDir(t), vector.Tree)
			target := filepath.Join(root, filepath.FromSlash(path))
			if err := os.WriteFile(target, []byte("process.exit(0);\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			_, err := Verify(validBinding(vector.Expected), filepath.Join(root, LauncherName))
			wantRefusal(t, err, StepDigest, "does not equal the bound")
		})
	}
}
