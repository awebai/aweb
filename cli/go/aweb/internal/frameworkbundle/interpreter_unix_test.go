//go:build unix

package frameworkbundle

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// fakeNode writes an executable that answers --version with version, standing
// in for an interpreter of that version.
func fakeNode(t *testing.T, dir, version string) string {
	t.Helper()
	path := filepath.Join(dir, "node")
	script := "#!/bin/sh\nif [ \"$1\" = --version ] && [ $# -eq 1 ]; then printf '%s\\n' '" + version + "'; exit 0; fi\nexit 9\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	chmod(t, path, 0o755)
	return path
}

func TestSupportedNodeIsTheFrameworksEnginesRange(t *testing.T) {
	raw, err := os.ReadFile("../../../../../framework/package.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Engines struct {
			Node string `json:"node"`
		} `json:"engines"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Engines.Node != SupportedNode {
		t.Fatalf("framework engines.node %q, SupportedNode %q", manifest.Engines.Node, SupportedNode)
	}
}

func TestCheckNodeAdmitsEachVersionInRangeAndRefusesTheRest(t *testing.T) {
	cases := []struct {
		version string
		ok      bool
	}{
		{"v22.13.0", true},
		{"v22.23.5", true},
		{"v23.4.0", true},
		{"v26.14.0", true},
		{"v22.12.0", false},
		{"v23.3.0", false},
		{"v21.99.99", false},
		{"v20.18.0", false},
		{"v24.0.0-nightly20260101", false},
	}
	for _, tc := range cases {
		t.Run(tc.version, func(t *testing.T) {
			node := fakeNode(t, canonicalTempDir(t), tc.version)
			got, err := CheckNode(node)
			if tc.ok {
				if err != nil {
					t.Fatal(err)
				}
				if got.Path != node || got.Version != strings.TrimPrefix(tc.version, "v") {
					t.Fatalf("interpreter %+v", got)
				}
				return
			}
			wantRefusal(t, err, StepInterpreter, "E_NODE_UNSUPPORTED")
			if !strings.Contains(err.Error(), SupportedNode) {
				t.Fatalf("refusal %q does not name the range", err)
			}
			var refusal *Refusal
			_ = errors.As(err, &refusal)
			if refusal.Reason != "E_NODE_UNSUPPORTED" {
				t.Fatalf("reason %q", refusal.Reason)
			}
		})
	}
}

func TestCheckNodeRefusesAnUnusableInterpreter(t *testing.T) {
	cases := []struct {
		name   string
		node   func(t *testing.T, dir string) string
		detail string
	}{
		{"relative", func(t *testing.T, dir string) string { return "node" }, "is not an absolute path"},
		{"missing", func(t *testing.T, dir string) string { return filepath.Join(dir, "node") }, "does not exist"},
		{"not executable", func(t *testing.T, dir string) string {
			node := fakeNode(t, dir, "v22.13.0")
			chmod(t, node, 0o644)
			return node
		}, "is not an executable regular file"},
		{"a directory", func(t *testing.T, dir string) string {
			node := filepath.Join(dir, "node")
			if err := os.Mkdir(node, 0o755); err != nil {
				t.Fatal(err)
			}
			return node
		}, "is not an executable regular file"},
		{"an answer without the v", func(t *testing.T, dir string) string { return fakeNode(t, dir, "22.13.0") }, "did not answer a Node.js version"},
		{"an empty answer", func(t *testing.T, dir string) string { return fakeNode(t, dir, "") }, "did not answer a Node.js version"},
		{"a word for an answer", func(t *testing.T, dir string) string { return fakeNode(t, dir, "vnext") }, "did not answer a Node.js version"},
		{"no version answer", func(t *testing.T, dir string) string {
			node := filepath.Join(dir, "node")
			if err := os.WriteFile(node, []byte("#!/bin/sh\nexit 3\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			chmod(t, node, 0o755)
			return node
		}, "did not answer --version"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CheckNode(tc.node(t, canonicalTempDir(t)))
			wantRefusal(t, err, StepInterpreter, tc.detail)
			var refusal *Refusal
			_ = errors.As(err, &refusal)
			if refusal.Reason != "" || strings.Contains(err.Error(), ReasonNodeUnsupported) {
				t.Fatalf("an unusable interpreter is reported as an unsupported version: %v (reason %q)", err, refusal.Reason)
			}
		})
	}
}

// A probe whose descendant keeps the answer pipe open is bounded by the time
// limit and its wait delay, not by the descendant's lifetime.
func TestCheckNodeProbeIsBoundedWhenADescendantHoldsTheAnswer(t *testing.T) {
	dir := canonicalTempDir(t)
	node := filepath.Join(dir, "node")
	script := "#!/bin/sh\necho v22.13.0\n(sleep 60) &\nexit 0\n"
	if err := os.WriteFile(node, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	chmod(t, node, 0o755)
	started := time.Now()
	_, _ = CheckNode(node)
	if elapsed := time.Since(started); elapsed > nodeProbeTimeout+nodeProbeWaitDelay+2*time.Second {
		t.Fatalf("the probe took %s, past its limit", elapsed)
	}
}

// mkdirs makes each directory with mode 0755.
func mkdirs(t *testing.T, dirs ...string) {
	t.Helper()
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// relink points link at target, as a package manager's upgrade moves it.
func relink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Remove(link); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

// The pinned interpreter is where node was found on PATH, such as Homebrew's
// /opt/homebrew/bin/node, a link its owner moves to each new version
// (aweb-aeih). Each check resolves it again and admits the version it now
// names, so an upgrade that removes the old version keeps the service
// running; the interpreter checked and run is the resolved one.
func TestCheckNodeFollowsALinkItsOwnerRetargets(t *testing.T) {
	dir := canonicalTempDir(t)
	first, second, bin := filepath.Join(dir, "Cellar", "node", "22.13.0", "bin"), filepath.Join(dir, "Cellar", "node", "24.11.0", "bin"), filepath.Join(dir, "bin")
	mkdirs(t, first, second, bin)
	pinned := filepath.Join(bin, "node")
	relink(t, "../Cellar/node/22.13.0/bin/node", pinned)
	old := fakeNode(t, first, "v22.13.0")
	got, err := CheckNode(pinned)
	if err != nil {
		t.Fatalf("the pinned link before the upgrade: %v", err)
	}
	if got.Path != old || got.Version != "22.13.0" {
		t.Fatalf("before the upgrade: %+v, want %s", got, old)
	}
	upgraded := fakeNode(t, second, "v24.11.0")
	relink(t, "../Cellar/node/24.11.0/bin/node", pinned)
	if err := os.RemoveAll(filepath.Join(dir, "Cellar", "node", "22.13.0")); err != nil {
		t.Fatal(err)
	}
	got, err = CheckNode(pinned)
	if err != nil {
		t.Fatalf("the pinned link after the upgrade removed the old version: %v", err)
	}
	if got.Path != upgraded || got.Version != "24.11.0" {
		t.Fatalf("after the upgrade: %+v, want %s", got, upgraded)
	}
}

// A linked directory on the way, as fnm's default alias is, is followed the
// same way, and the interpreter is admitted at its real path.
func TestCheckNodeFollowsALinkedDirectory(t *testing.T) {
	dir := canonicalTempDir(t)
	installation := filepath.Join(dir, "node-versions", "v22.13.0", "installation")
	mkdirs(t, filepath.Join(installation, "bin"), filepath.Join(dir, "aliases"))
	real := fakeNode(t, filepath.Join(installation, "bin"), "v22.13.0")
	relink(t, installation, filepath.Join(dir, "aliases", "default"))
	got, err := CheckNode(filepath.Join(dir, "aliases", "default", "bin", "node"))
	if err != nil {
		t.Fatal(err)
	}
	if got.Path != real {
		t.Fatalf("path %q, want %q", got.Path, real)
	}
}

// Each link on the way is only as safe as the directory that holds it and
// those above it: another user who can write there can retarget the link.
// The refusal names the link and the directory.
func TestCheckNodeRefusesALinkInADirectoryAnotherUserCanChange(t *testing.T) {
	dir := canonicalTempDir(t)
	real, shared := filepath.Join(dir, "real"), filepath.Join(dir, "shared")
	mkdirs(t, real, shared)
	fakeNode(t, real, "v22.13.0")
	link := filepath.Join(shared, "node")
	relink(t, filepath.Join(real, "node"), link)
	chmod(t, shared, 0o777)
	_, err := CheckNode(link)
	wantRefusal(t, err, StepInterpreter, shared+" is writable by another user")
	if !strings.Contains(err.Error(), link) {
		t.Fatalf("the refusal does not name the link %s: %v", link, err)
	}
}

// A link to nothing, as an upgrade that removed a version without moving the
// link leaves it, is refused naming both.
func TestCheckNodeRefusesADanglingLink(t *testing.T) {
	dir := canonicalTempDir(t)
	link := filepath.Join(dir, "node")
	gone := filepath.Join(dir, "gone", "node")
	relink(t, gone, link)
	_, err := CheckNode(link)
	wantRefusal(t, err, StepInterpreter, gone+", which does not exist")
	if !strings.Contains(err.Error(), link) {
		t.Fatalf("the refusal does not name the link %s: %v", link, err)
	}
}

// A loop of links, or a chain longer than any manager makes, is refused.
func TestCheckNodeRefusesALoopOfLinks(t *testing.T) {
	dir := canonicalTempDir(t)
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	relink(t, b, a)
	relink(t, a, b)
	_, err := CheckNode(a)
	wantRefusal(t, err, StepInterpreter, "links")
}

// A retarget to an unsupported version is refused as any unsupported
// interpreter is, and does not run past its version probe.
func TestCheckNodeRefusesAnUnsupportedVersionAfterARetarget(t *testing.T) {
	dir := canonicalTempDir(t)
	good, old := filepath.Join(dir, "good"), filepath.Join(dir, "old")
	mkdirs(t, good, old)
	fakeNode(t, good, "v22.13.0")
	fakeNode(t, old, "v20.1.0")
	link := filepath.Join(dir, "node")
	relink(t, filepath.Join(good, "node"), link)
	if _, err := CheckNode(link); err != nil {
		t.Fatal(err)
	}
	relink(t, filepath.Join(old, "node"), link)
	_, err := CheckNode(link)
	wantRefusal(t, err, StepInterpreter, ReasonNodeUnsupported)
}

// An admissible replacement at the same canonical path, as an upgrade by its
// owner leaves it, passes the recheck.
func TestCheckNodeAdmitsAReplacementAtTheSamePath(t *testing.T) {
	dir := canonicalTempDir(t)
	node := fakeNode(t, dir, "v22.13.0")
	if _, err := CheckNode(node); err != nil {
		t.Fatal(err)
	}
	fakeNode(t, dir, "v24.11.0")
	got, err := CheckNode(node)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != "24.11.0" {
		t.Fatalf("version %q", got.Version)
	}
}

func TestCheckNodeRefusesUnsafeOwnershipOrPermissions(t *testing.T) {
	t.Run("group-writable interpreter", func(t *testing.T) {
		node := fakeNode(t, canonicalTempDir(t), "v22.13.0")
		chmod(t, node, 0o775)
		_, err := CheckNode(node)
		wantRefusal(t, err, StepInterpreter, "is writable by another user")
	})
	t.Run("other-writable interpreter", func(t *testing.T) {
		node := fakeNode(t, canonicalTempDir(t), "v22.13.0")
		chmod(t, node, 0o757)
		_, err := CheckNode(node)
		wantRefusal(t, err, StepInterpreter, "is writable by another user")
	})
	t.Run("group-writable controlling directory", func(t *testing.T) {
		dir := filepath.Join(canonicalTempDir(t), "Cellar")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		inner := filepath.Join(dir, "node", "22.13.0", "bin")
		if err := os.MkdirAll(inner, 0o755); err != nil {
			t.Fatal(err)
		}
		node := fakeNode(t, inner, "v22.13.0")
		// The operator's own group, which is not macOS's admin group.
		if err := os.Chown(dir, -1, os.Getegid()); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS == "darwin" && os.Getegid() == macOSAdminGroup {
			t.Skip("the operator's group is the admin group")
		}
		chmod(t, dir, 0o775)
		t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
		notPrivate(t, dir)
		_, err := CheckNode(node)
		wantRefusal(t, err, StepInterpreter, dir+" is writable by another user")
		private(t, dir)
		_, err = CheckNode(node)
		wantPrivateGroupAnswer(t, err, StepInterpreter, dir)
	})
	t.Run("owned by another user", func(t *testing.T) {
		node := fakeNode(t, canonicalTempDir(t), "v22.13.0")
		err := checkNodeOwnership(node, uint32(os.Geteuid())+1)
		wantRefusal(t, err, StepInterpreter, "is owned by uid")
	})
	// Every offending path is named at once, with its owner, so a person who
	// fixes the first one is not then refused for the next (aweb-adyx.11.19,
	// item 1, from the customer walk's nodejs.org tarball). Whose another
	// user's path should be is not the proof's to guess: it proposes no
	// command for it, and points to a Node.js of the operator's own.
	t.Run("every offending path, at once, and no command for another's", func(t *testing.T) {
		bin := filepath.Join(canonicalTempDir(t), "local", "bin")
		if err := os.MkdirAll(bin, 0o755); err != nil {
			t.Fatal(err)
		}
		node := fakeNode(t, bin, "v22.13.0")
		local := filepath.Dir(bin)
		chmod(t, local, 0o775)
		t.Cleanup(func() { _ = os.Chmod(local, 0o755) })
		if runtime.GOOS == "darwin" && os.Getegid() == macOSAdminGroup {
			t.Skip("the operator's group is the admin group")
		}
		// As another operator, every path the test owns is someone else's.
		uid, other := uint32(os.Geteuid()), uint32(os.Geteuid())+1
		detail := nodeRefusal(t, checkNodeOwnership(node, other))
		for _, want := range []string{
			fmt.Sprintf("\n  %s is owned by uid %d\n", node, uid),
			fmt.Sprintf("\n  %s is owned by uid %d\n", bin, uid),
			fmt.Sprintf("\n  %s is owned by uid %d and writable by another user", local, uid),
			fmt.Sprintf("owned by you (uid %d) or root", other),
			"https://nodejs.org/en/download",
			"ask whoever administers them",
		} {
			if !strings.Contains(detail, want) {
				t.Errorf("the refusal does not say %q:\n%s", want, detail)
			}
		}
		if strings.Contains(detail, "chown") || strings.Contains(detail, "chmod") {
			t.Errorf("the refusal proposes changing another user's path:\n%s", detail)
		}
	})
	// The operator's own paths are fixed by a chmod that clears only the
	// refused bits, alone on its line, with nothing pasted after it. A
	// shared ancestor, such as a sticky scratch directory root owns, is
	// named, never a command's target.
	t.Run("the operator's own paths get a chmod on a line of its own", func(t *testing.T) {
		dir := filepath.Join(canonicalTempDir(t), "nvm")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		node := fakeNode(t, dir, "v22.13.0")
		chmod(t, dir, 0o775)
		t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
		if runtime.GOOS == "darwin" && os.Getegid() == macOSAdminGroup {
			t.Skip("the operator's group is the admin group")
		}
		notPrivate(t, dir)
		detail := nodeRefusal(t, checkNodeOwnership(node, uint32(os.Geteuid())))
		if !strings.Contains(detail, "\n  chmod g-w "+dir+"\n") || strings.Contains(detail, "go-w") || strings.Contains(detail, "sudo") {
			t.Fatalf("an operator's group-writable directory:\n%s", detail)
		}
	})
	// A sticky directory is shared by design, such as a scratch directory
	// everyone writes in: it is named, and never a command's target, whoever
	// owns it and whoever the operator is, root included.
	t.Run("a shared ancestor is named, never changed", func(t *testing.T) {
		for _, c := range []struct{ owner, operator uint32 }{{0, 1001}, {0, 0}, {1001, 1001}} {
			var found nodeProblems
			scratch := syscall.Stat_t{Uid: c.owner}
			scratch.Mode = typedMode(scratch.Mode, syscall.S_IFDIR|syscall.S_ISVTX|0o777)
			found.add("/tmp", scratch, uint32(scratch.Mode), c.operator)
			detail := found.refusal("/tmp/node", c.operator)
			if !strings.Contains(detail, "\n  /tmp is writable by another user") || strings.Contains(detail, "chmod") || !strings.Contains(detail, "ask whoever administers them") {
				t.Fatalf("a sticky scratch directory owned by uid %d, operator uid %d:\n%s", c.owner, c.operator, detail)
			}
		}
		// The positive control: the operator's own plain 0775 directory.
		var found nodeProblems
		own := syscall.Stat_t{Uid: 1001}
		own.Mode = typedMode(own.Mode, syscall.S_IFDIR|0o775)
		found.add("/home/sam/nvm", own, uint32(own.Mode), 1001)
		if detail := found.refusal("/home/sam/nvm/node", 1001); !strings.Contains(detail, "\n  chmod g-w /home/sam/nvm\n") {
			t.Fatalf("the operator's own directory:\n%s", detail)
		}
	})
}

// nodeRefusal is the detail of an interpreter refusal.
func nodeRefusal(t *testing.T, err error) string {
	t.Helper()
	var refused *Refusal
	if !errors.As(err, &refused) || refused.Step != StepInterpreter {
		t.Fatalf("refusal: %v", err)
	}
	return refused.Detail
}

// On macOS the admin group may write a directory above the interpreter, so
// a fix for its other-write leaves the group's alone.
func TestTheNodeFixClearsOnlyTheRefusedBits(t *testing.T) {
	operator := uint32(os.Geteuid())
	var found nodeProblems
	admin := syscall.Stat_t{Uid: operator, Gid: macOSAdminGroup}
	admin.Mode = typedMode(admin.Mode, syscall.S_IFDIR|0o777)
	found.add("/opt/homebrew", admin, darwinMode(admin, operator), operator)
	plain := syscall.Stat_t{Uid: operator}
	plain.Mode = typedMode(plain.Mode, syscall.S_IFDIR|0o777)
	found.add("/opt/other", plain, darwinMode(plain, operator), operator)
	if commands := found.commands(); strings.Join(commands, "|") != "chmod o-w /opt/homebrew|chmod go-w /opt/other" {
		t.Fatalf("commands: %q", commands)
	}
	if detail := found.refusal("/opt/other/node", operator); !strings.HasSuffix(detail, "\n  chmod go-w /opt/other\nThen run this again.") {
		t.Fatalf("refusal:\n%s", detail)
	}
}

// Homebrew's layout on macOS: a directory above the interpreter the admin
// group may write. Nothing else may be group-writable, and the bundle's own
// directories never.
func TestCheckNodeDirectoryAdmitsTheMacOSAdminGroupOnly(t *testing.T) {
	const operator, other, staff = 501, 502, 20
	cases := []struct {
		name   string
		goos   string
		uid    uint32
		gid    uint32
		mode   uint32
		detail string
	}{
		{"the operator's, admin group", "darwin", operator, macOSAdminGroup, 0o775, ""},
		{"root's, admin group", "darwin", 0, macOSAdminGroup, 0o775, ""},
		{"another group", "darwin", operator, staff, 0o775, "is writable by another user"},
		{"admin group and others", "darwin", operator, macOSAdminGroup, 0o777, "is writable by another user"},
		{"another user's, admin group", "darwin", other, macOSAdminGroup, 0o775, "is owned by uid"},
		{"gid 80 on Linux", "linux", operator, macOSAdminGroup, 0o775, "is writable by another user"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stat syscall.Stat_t
			if err := syscall.Lstat(canonicalTempDir(t), &stat); err != nil {
				t.Fatal(err)
			}
			stat.Uid, stat.Gid = tc.uid, tc.gid
			stat.Mode = stat.Mode&^0o777 | typedMode(stat.Mode, tc.mode)
			err := checkNodeDirectory(tc.goos, "/d", stat, operator)
			if tc.detail == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			wantRefusal(t, err, StepOwnership, tc.detail)
		})
	}
	t.Run("the bundle's directories keep the rule", func(t *testing.T) {
		var stat syscall.Stat_t
		if err := syscall.Lstat(canonicalTempDir(t), &stat); err != nil {
			t.Fatal(err)
		}
		stat.Uid, stat.Gid = operator, macOSAdminGroup
		stat.Mode = stat.Mode&^0o777 | typedMode(stat.Mode, 0o775)
		wantRefusal(t, checkControllingDirectory("/d", stat, operator), StepOwnership, "is writable by another user")
	})
}

// On a Mac whose operator is an admin, the whole check admits a Node.js below
// such a directory, and the bundle's digest still refuses one.
func TestCheckNodeAdmitsHomebrewsLayout(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS only")
	}
	cellar := filepath.Join(canonicalTempDir(t), "Cellar")
	inner := filepath.Join(cellar, "node", "22.13.0", "bin")
	if err := os.MkdirAll(inner, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(cellar, -1, macOSAdminGroup); err != nil {
		t.Skipf("the operator cannot give a directory to the admin group: %v", err)
	}
	node := fakeNode(t, inner, "v22.13.0")
	chmod(t, cellar, 0o775)
	if _, err := CheckNode(node); err != nil {
		t.Fatal(err)
	}
	_, err := Digest(inner)
	wantRefusal(t, err, StepOwnership, cellar+" is writable by another user")
	chmod(t, node, 0o775)
	_, err = CheckNode(node)
	wantRefusal(t, err, StepInterpreter, "is writable by another user")
}

// typedMode is mode in the type of like, which differs by platform.
func typedMode[M ~uint16 | ~uint32](like M, mode uint32) M { return M(mode) }

// The version probe runs with an environment built from nothing, so an
// inherited NODE_OPTIONS cannot load code into it.
func TestCheckNodeProbesWithAnEmptyEnvironment(t *testing.T) {
	dir := canonicalTempDir(t)
	node := filepath.Join(dir, "node")
	script := "#!/bin/sh\nif [ -n \"$NODE_OPTIONS\" ] || [ -n \"$HOME\" ]; then echo v1.0.0; exit 0; fi\necho v22.13.0\n"
	if err := os.WriteFile(node, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	chmod(t, node, 0o755)
	t.Setenv("NODE_OPTIONS", "--require /nonexistent/inject.js")
	if _, err := CheckNode(node); err != nil {
		t.Fatal(err)
	}
}
