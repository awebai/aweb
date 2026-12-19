//go:build unix

package releasepair

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
)

type vectorFile struct {
	Path        string `json:"path"`
	ContentUTF8 string `json:"content_utf8"`
	Executable  bool   `json:"executable"`
}

type digestVector struct {
	Tree     []vectorFile `json:"tree"`
	Expected string       `json:"expected"`
	Controls []struct {
		Name                  string       `json:"name"`
		Set                   []vectorFile `json:"set"`
		ExpectedWhereBothName string       `json:"expected_where_both_names_exist"`
	} `json:"controls"`
}

func loadVector(t *testing.T) digestVector {
	t.Helper()
	raw, err := os.ReadFile("../../../../../docs/vectors/framework-bundle-digest-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector digestVector
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	return vector
}

// stagePair writes the staged pair: the executable aweb and the vector tree
// as framework/, with explicit modes. It stages under the user's cache, where
// the directory group is the user's, so a setgid bit set in a test is kept.
func stagePair(t *testing.T, tree []vectorFile) string {
	t.Helper()
	stage := filepath.Join(frameworktest.Dir(t), "stage")
	mustMkdir(t, filepath.Join(stage, "framework"))
	writeMode(t, filepath.Join(stage, "aweb"), "#!/bin/sh\necho the native executable\n", 0o755)
	for _, entry := range tree {
		path := filepath.Join(stage, "framework", filepath.FromSlash(entry.Path))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		mode := os.FileMode(0o644)
		if entry.Executable {
			mode = 0o755
		}
		writeMode(t, path, entry.ContentUTF8, mode)
	}
	return stage
}

func mustMkdir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
}

func writeMode(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func archiveOf(t *testing.T, stage string) []byte {
	t.Helper()
	var archive bytes.Buffer
	if err := Archive(&archive, stage); err != nil {
		t.Fatal(err)
	}
	return archive.Bytes()
}

// rawArchive is a gzip tar of headers as given, for entries no staged
// directory on this filesystem could hold.
func rawArchive(t *testing.T, headers []*tar.Header, contents []string) []byte {
	t.Helper()
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	tw := tar.NewWriter(gz)
	for i, header := range headers {
		if header.Typeflag == tar.TypeReg {
			header.Size = int64(len(contents[i]))
		}
		if err := tw.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if header.Typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte(contents[i])); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func dir(name string) *tar.Header { return &tar.Header{Name: name, Typeflag: tar.TypeDir, Mode: 0o755} }
func file(name string) *tar.Header {
	return &tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644}
}

func wantRefused(t *testing.T, err error, detail string) {
	t.Helper()
	if err == nil {
		t.Fatalf("not refused; want %q", detail)
	}
	if !strings.Contains(err.Error(), detail) {
		t.Fatalf("refusal %q, want %q", err, detail)
	}
}

// The round trip the vector requires: the bundle extracted from the archive
// digests to the value the staged bytes gave, and the executable keeps its
// bytes and mode.
func TestInstallOfTheArchiveDigestsToTheStagedValue(t *testing.T) {
	vector := loadVector(t)
	stage := stagePair(t, vector.Tree)
	dest := filepath.Join(frameworktest.Dir(t), "release")
	if err := Install(bytes.NewReader(archiveOf(t, stage)), dest); err != nil {
		t.Fatal(err)
	}
	digest, err := frameworkbundle.Digest(filepath.Join(dest, "framework"))
	if err != nil {
		t.Fatal(err)
	}
	if digest != vector.Expected {
		t.Fatalf("extracted digest %s, staged %s", digest, vector.Expected)
	}
	info, err := os.Stat(filepath.Join(dest, "aweb"))
	if err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("installed executable %v, %v", info, err)
	}
	staged, _ := os.ReadFile(filepath.Join(stage, "aweb"))
	installed, _ := os.ReadFile(filepath.Join(dest, "aweb"))
	if !bytes.Equal(staged, installed) {
		t.Fatal("the installed executable differs from the staged one")
	}
}

// Two archives of the same stage are the same bytes.
func TestArchiveIsReproducible(t *testing.T) {
	stage := stagePair(t, loadVector(t).Tree)
	if !bytes.Equal(archiveOf(t, stage), archiveOf(t, stage)) {
		t.Fatal("two archives of one stage differ")
	}
}

func TestArchiveRefusesAStageThatIsNotThePair(t *testing.T) {
	vector := loadVector(t)
	cases := []struct {
		name   string
		damage func(t *testing.T, stage string)
		detail string
	}{
		{"no executable", func(t *testing.T, stage string) { _ = os.Remove(filepath.Join(stage, "aweb")) }, "aweb"},
		{"no framework", func(t *testing.T, stage string) { _ = os.RemoveAll(filepath.Join(stage, "framework")) }, "framework"},
		{"another entry", func(t *testing.T, stage string) { writeMode(t, filepath.Join(stage, "README"), "x", 0o644) }, "README"},
		{"a link in the bundle", func(t *testing.T, stage string) {
			link := filepath.Join(stage, "framework", "link")
			if err := os.Symlink("bin/oats.mjs", link); err != nil {
				t.Fatal(err)
			}
			// A link's own mode means nothing, and Linux always gives a link
			// rwxrwxrwx. Give it that mode where the platform lets a link's
			// mode be set, so the link is diagnosed as a link on every target.
			_ = unix.Fchmodat(unix.AT_FDCWD, link, 0o777, unix.AT_SYMLINK_NOFOLLOW)
			info, err := os.Lstat(link)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm()&0o022 == 0 {
				t.Fatalf("the link's mode %s lacks the group and other write a Linux link has", info.Mode())
			}
		}, "symbolic link"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stage := stagePair(t, vector.Tree)
			tc.damage(t, stage)
			wantRefused(t, Archive(&bytes.Buffer{}, stage), tc.detail)
		})
	}
}

func TestInstallRefusesAnExistingDestination(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "release")
	mustMkdir(t, dest)
	archive := archiveOf(t, stagePair(t, loadVector(t).Tree))
	wantRefused(t, Install(bytes.NewReader(archive), dest), "already exists")
}

// Every entry is created exclusively: an archive entry that is not a clean
// directory or regular file, or a name already present, is refused, and a
// refused install leaves nothing behind.
func TestInstallRefusesAnEntryItCannotCreateExclusively(t *testing.T) {
	cases := []struct {
		name     string
		headers  []*tar.Header
		contents []string
		detail   string
	}{
		{"a duplicate file", []*tar.Header{dir("framework"), file("framework/a"), file("framework/a")}, []string{"", "1", "2"}, "already exists"},
		{"a duplicate directory", []*tar.Header{dir("framework"), dir("framework")}, []string{"", ""}, "already exists"},
		{"a symbolic link", []*tar.Header{dir("framework"), {Name: "framework/l", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}}, []string{"", ""}, "neither a regular file nor a directory"},
		{"a hard link", []*tar.Header{dir("framework"), file("framework/a"), {Name: "framework/h", Typeflag: tar.TypeLink, Linkname: "framework/a"}}, []string{"", "1", ""}, "neither a regular file nor a directory"},
		{"a parent segment", []*tar.Header{dir("framework"), file("framework/../escaped")}, []string{"", "x"}, "not a clean relative path"},
		{"an absolute path", []*tar.Header{file("/escaped")}, []string{"x"}, "not a clean relative path"},
		{"an entry before its directory", []*tar.Header{file("framework/a")}, []string{"x"}, "framework/a"},
		{"a setuid file", []*tar.Header{dir("framework"), {Name: "framework/s", Typeflag: tar.TypeReg, Mode: 0o4755}}, []string{"", "x"}, "unsafe mode"},
		{"a group-writable directory", []*tar.Header{{Name: "framework", Typeflag: tar.TypeDir, Mode: 0o775}}, []string{""}, "unsafe mode"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), "release")
			wantRefused(t, Install(bytes.NewReader(rawArchive(t, tc.headers, tc.contents)), dest), tc.detail)
			if _, err := os.Lstat(dest); !os.IsNotExist(err) {
				t.Fatalf("a refused install left %s: %v", dest, err)
			}
		})
	}
}

// holdsBoth reports whether dir's filesystem holds both names as two
// entries, by creating them exclusively.
func holdsBoth(t *testing.T, dir, first, second string) bool {
	t.Helper()
	probe := filepath.Join(dir, "probe")
	mustMkdir(t, probe)
	defer os.RemoveAll(probe)
	writeMode(t, filepath.Join(probe, first), "", 0o644)
	created, err := os.OpenFile(filepath.Join(probe, second), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err == nil {
		created.Close()
		return true
	}
	if !errors.Is(err, syscall.EEXIST) {
		t.Fatal(err)
	}
	return false
}

// The vector's case and normalization pairs, in an archive of the whole pair:
// where the target cannot hold both names the second exclusive create is
// refused, never merged; where it can, every name, both twins included, is
// installed with its own content and the bundle digests to the vector's value.
func TestInstallOfANamePairIsRefusedOrHoldsBoth(t *testing.T) {
	vector := loadVector(t)
	for _, name := range []string{"case pair", "normalization pair"} {
		t.Run(name, func(t *testing.T) {
			var tree []vectorFile
			want := ""
			for _, control := range vector.Controls {
				if control.Name != name {
					continue
				}
				want = control.ExpectedWhereBothName
				set := map[string]vectorFile{}
				for _, entry := range control.Set {
					set[entry.Path] = entry
				}
				for _, entry := range vector.Tree {
					if replaced, ok := set[entry.Path]; ok {
						entry = replaced
						delete(set, entry.Path)
					}
					tree = append(tree, entry)
				}
				for _, entry := range control.Set {
					if _, pending := set[entry.Path]; pending {
						tree = append(tree, entry)
					}
				}
			}
			files := map[string]vectorFile{}
			for _, entry := range tree {
				files[entry.Path] = entry
			}
			var headers []*tar.Header
			var contents []string
			made := map[string]bool{}
			var paths []string
			for path := range files {
				paths = append(paths, path)
			}
			sort.Strings(paths)
			headers = append(headers, &tar.Header{Name: "aweb", Typeflag: tar.TypeReg, Mode: 0o755}, dir("framework"))
			contents = append(contents, "#!/bin/sh\necho the native executable\n", "")
			for _, path := range paths {
				parts := strings.Split(path, "/")
				for i := 1; i < len(parts); i++ {
					parent := "framework/" + strings.Join(parts[:i], "/")
					if !made[parent] {
						made[parent] = true
						headers, contents = append(headers, dir(parent)), append(contents, "")
					}
				}
				header := file("framework/" + path)
				if files[path].Executable {
					header.Mode = 0o755
				}
				headers, contents = append(headers, header), append(contents, files[path].ContentUTF8)
			}
			pair := map[string][2]string{"case pair": {"A-C", "a-c"}, "normalization pair": {"é", "é"}}[name]
			parent := frameworktest.Dir(t)
			both := holdsBoth(t, parent, pair[0], pair[1])
			t.Logf("the target filesystem holds both names of the %s: %t", name, both)
			dest := filepath.Join(parent, "release")
			err := Install(bytes.NewReader(rawArchive(t, headers, contents)), dest)
			if !both {
				wantRefused(t, err, "already exists")
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, path := range paths {
				installed, err := os.ReadFile(filepath.Join(dest, "framework", filepath.FromSlash(path)))
				if err != nil || string(installed) != files[path].ContentUTF8 {
					t.Fatalf("framework/%s installed as %q (%v), want %q", path, installed, err, files[path].ContentUTF8)
				}
			}
			digest, err := frameworkbundle.Digest(filepath.Join(dest, "framework"))
			if err != nil || digest != want {
				t.Fatalf("both names installed digest to %s (%v), want %s", digest, err, want)
			}
		})
	}
}

// An install is verified against the bound digest: the matching archive is
// kept, and one whose bundle digests to anything else is removed.
func TestInstallVerifiedKeepsOnlyTheBoundBundle(t *testing.T) {
	vector := loadVector(t)
	archive := archiveOf(t, stagePair(t, vector.Tree))
	parent := frameworktest.Dir(t)
	kept := filepath.Join(parent, "kept")
	if err := InstallVerified(bytes.NewReader(archive), kept, vector.Expected); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(kept, "framework", "aweb-framework")); err != nil {
		t.Fatal(err)
	}
	other := "sha256-" + strings.Repeat("0", 64)
	refused := filepath.Join(parent, "refused")
	wantRefused(t, InstallVerified(bytes.NewReader(archive), refused, other), "does not equal the bound")
	if _, err := os.Lstat(refused); !os.IsNotExist(err) {
		t.Fatalf("a bundle that failed its digest was kept: %v", err)
	}
}

// The packager's archive check refuses a setuid, setgid, group-writable or
// other-writable entry of the stage, on the executable and inside framework/,
// before it writes anything.
func TestArchiveRefusesAnUnsafeModeInTheStage(t *testing.T) {
	vector := loadVector(t)
	bits := []struct {
		name string
		bit  os.FileMode
	}{
		{"setuid", os.ModeSetuid},
		{"setgid", os.ModeSetgid},
		{"group write", 0o020},
		{"other write", 0o002},
	}
	targets := []struct {
		name string
		path func(stage string) string
		base os.FileMode
	}{
		{"the executable", func(stage string) string { return filepath.Join(stage, "aweb") }, 0o755},
		{"a bundle file", func(stage string) string { return filepath.Join(stage, "framework", "bin", "oats.mjs") }, 0o644},
		{"a bundle directory", func(stage string) string { return filepath.Join(stage, "framework", "bin") }, os.ModeDir | 0o755},
	}
	for _, target := range targets {
		for _, bit := range bits {
			t.Run(target.name+" "+bit.name, func(t *testing.T) {
				stage := stagePair(t, vector.Tree)
				path := target.path(stage)
				if err := os.Chmod(path, target.base.Perm()|bit.bit); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(path, target.base.Perm()) })
				info, err := os.Lstat(path)
				if err != nil {
					t.Fatal(err)
				}
				if info.Mode()&bit.bit == 0 {
					t.Fatalf("the stage did not keep %s on %s", bit.name, path)
				}
				var out bytes.Buffer
				wantRefused(t, Archive(&out, stage), "unsafe mode")
				if out.Len() != 0 {
					t.Fatalf("a refused archive wrote %d bytes", out.Len())
				}
			})
		}
	}
}

// Install admits exactly the pair Archive writes: the executable aweb and
// the directory framework/, and nothing else at the top.
func TestInstallRefusesAnArchiveThatIsNotThePair(t *testing.T) {
	cases := []struct {
		name     string
		headers  []*tar.Header
		contents []string
		detail   string
	}{
		{"no executable", []*tar.Header{dir("framework"), file("framework/a")}, []string{"", "x"}, "aweb"},
		{"no framework", []*tar.Header{{Name: "aweb", Typeflag: tar.TypeReg, Mode: 0o755}}, []string{"x"}, "framework"},
		{"another top-level entry", []*tar.Header{{Name: "aweb", Typeflag: tar.TypeReg, Mode: 0o755}, dir("framework"), file("README")}, []string{"x", "", "y"}, "README"},
		{"the executable as a directory", []*tar.Header{dir("aweb"), dir("framework")}, []string{"", ""}, "aweb"},
		{"the framework as a file", []*tar.Header{{Name: "aweb", Typeflag: tar.TypeReg, Mode: 0o755}, file("framework")}, []string{"x", "y"}, "framework"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), "release")
			wantRefused(t, Install(bytes.NewReader(rawArchive(t, tc.headers, tc.contents)), dest), tc.detail)
			if _, err := os.Lstat(dest); !os.IsNotExist(err) {
				t.Fatalf("a refused install left %s: %v", dest, err)
			}
		})
	}
}
