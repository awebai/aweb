//go:build unix

package frameworkbundle

import (
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/awebai/aw/aweb/internal/privategroup"
)

// darwinMode is the mode the rule reads for a directory above the
// interpreter on macOS.
func darwinMode(stat syscall.Stat_t, euid uint32) uint32 {
	mode, _ := nodeDirectoryMode("darwin", stat, euid)
	return mode
}

// proving replaces the private-group proof for one test: gid private is the
// operator's alone, and every other group is refused with reason.
func proving(t *testing.T, private uint32, reason string) *[]uint32 {
	t.Helper()
	saved := privateGroupProof
	t.Cleanup(func() { privateGroupProof = saved })
	var asked []uint32
	privateGroupProof = func(gid, euid uint32) privategroup.Proof {
		asked = append(asked, gid)
		if gid == private {
			return privategroup.Proof{OK: true}
		}
		return privategroup.Proof{Reason: reason}
	}
	return &asked
}

// groupOf is the group of path as it is on this host, whichever that is.
func groupOf(t *testing.T, path string) uint32 {
	t.Helper()
	var stat syscall.Stat_t
	if err := syscall.Lstat(path, &stat); err != nil {
		t.Fatal(err)
	}
	return stat.Gid
}

// notPrivate has the proof refuse the group of path, whichever it is on the
// host that runs the test, where it may be the operator's alone.
func notPrivate(t *testing.T, path string) {
	t.Helper()
	proving(t, groupOf(t, path)+1, "the test's group is shared")
}

// private has the proof accept the group of path.
func private(t *testing.T, path string) {
	t.Helper()
	proving(t, groupOf(t, path), "the test's other groups are shared")
}

// wantPrivateGroupAnswer is what a real directory writable by a proven
// private group comes to on this host: accepted on Linux, refused elsewhere.
func wantPrivateGroupAnswer(t *testing.T, err error, step, dir string) {
	t.Helper()
	if runtime.GOOS != "linux" {
		wantRefusal(t, err, step, dir+" is writable by another user")
		return
	}
	if err != nil {
		t.Fatalf("the operator's private group: %v", err)
	}
}

func directory(t *testing.T, uid, gid, perm uint32) syscall.Stat_t {
	t.Helper()
	var stat syscall.Stat_t
	if err := syscall.Lstat(canonicalTempDir(t), &stat); err != nil {
		t.Fatal(err)
	}
	stat.Uid, stat.Gid = uid, gid
	stat.Mode = stat.Mode&^0o7777 | typedMode(stat.Mode, perm)
	return stat
}

// nvm under Ubuntu's umask 002: every directory above Node is the
// operator's, group-writable by their private group. On Linux that group's
// write is excused once proven; others' write, another owner and another
// group are not, and macOS is unchanged.
func TestALinuxPrivateGroupsWriteIsExcusedOnceProven(t *testing.T) {
	const operator, other, private, shared = 1000, 1005, 1001, 100
	asked := proving(t, private, "the group users (gid 100) also lists quinn as a member")
	cases := []struct {
		name   string
		goos   string
		uid    uint32
		gid    uint32
		perm   uint32
		detail string
	}{
		{"the operator's private group", "linux", operator, private, 0o775, ""},
		{"root's directory, the operator's private group", "linux", 0, private, 0o775, ""},
		{"a shared group", "linux", operator, shared, 0o775, "is writable by another user (mode -rwxrwxr-x): its group (gid 100) is not one only you are in: the group users (gid 100) also lists quinn as a member"},
		{"the private group and others", "linux", operator, private, 0o777, "is writable by another user (mode -rwxrwxrwx)"},
		{"another user's, private group", "linux", other, private, 0o775, "is owned by uid 1005"},
		{"the same group on macOS", "darwin", operator, private, 0o775, "is writable by another user (mode -rwxrwxr-x)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stat := directory(t, tc.uid, tc.gid, tc.perm)
			for _, check := range []struct {
				what string
				err  error
			}{
				{"node directory", checkNodeDirectory(tc.goos, "/d", stat, operator)},
				{"controlling directory", checkControllingDirectoryOn(tc.goos, "/d", stat, operator)},
			} {
				if tc.detail == "" {
					if check.err != nil {
						t.Fatalf("%s: %v", check.what, check.err)
					}
					continue
				}
				wantRefusal(t, check.err, StepOwnership, tc.detail)
				if tc.goos == "darwin" || tc.gid == private {
					if strings.Contains(check.err.Error(), "only you are in") {
						t.Fatalf("%s: a group proof was said where none was refused: %v", check.what, check.err)
					}
				}
			}
		})
	}
	for _, gid := range *asked {
		if gid != private && gid != shared {
			t.Fatalf("the proof was asked for gid %d", gid)
		}
	}
}

// The proof is asked only for a Linux directory's group write: never on
// macOS, never for a directory nobody but its owner writes.
func TestThePrivateGroupProofIsAskedOnlyForALinuxGroupWrite(t *testing.T) {
	asked := proving(t, 1001, "never")
	for _, tc := range []struct {
		goos string
		perm uint32
	}{{"linux", 0o755}, {"darwin", 0o775}, {"linux", 0o757}} {
		stat := directory(t, 1000, 1001, tc.perm)
		_, _ = nodeDirectoryMode(tc.goos, stat, 1000)
		_ = checkControllingDirectoryOn(tc.goos, "/d", stat, 1000)
	}
	if len(*asked) != 0 {
		t.Fatalf("the proof was asked %d times", len(*asked))
	}
}

// The Node refusal names why a group was not accepted on the line of the
// path it concerns, and still offers the operator the chmod.
func TestTheNodeRefusalSaysWhyAGroupWasNotAccepted(t *testing.T) {
	const operator = 1000
	proving(t, 1001, "the account mallory (uid 1005) also has group 1002 as its primary group")
	var found nodeProblems
	refused := directory(t, operator, 1002, 0o775)
	mode, why := nodeDirectoryMode("linux", refused, operator)
	found.addWhy("/home/pat/.nvm", refused, mode, operator, why)
	excused := directory(t, operator, 1001, 0o775)
	mode, why = nodeDirectoryMode("linux", excused, operator)
	found.addWhy("/home/pat/.nvm/versions", excused, mode, operator, why)
	detail := found.refusal("/home/pat/.nvm/versions/node/v24/bin/node", operator)
	if !strings.Contains(detail, "\n  /home/pat/.nvm is writable by another user (mode -rwxrwxr-x): its group (gid 1002) is not one only you are in: the account mallory (uid 1005) also has group 1002 as its primary group\n") {
		t.Fatalf("refusal:\n%s", detail)
	}
	if strings.Contains(detail, "/home/pat/.nvm/versions ") || !strings.Contains(detail, "\n  chmod g-w /home/pat/.nvm\n") {
		t.Fatalf("refusal:\n%s", detail)
	}
}
