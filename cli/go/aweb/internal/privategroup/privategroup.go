// Package privategroup proves, on Linux, that a group can hold no member but
// the operator: a user-private group, as Debian and Ubuntu give every user
// (useradd's USERGROUPS_ENAB) with a login umask of 002. A directory whose
// group write is only that group's adds no writer the ownership rule does not
// already trust, as macOS's admin group adds only those who can become root.
//
// The proof reads the name service in full, never one entry, and holds only
// when the name service is plain files (and nss-systemd's records, which an
// enumeration includes):
//  1. /etc/nsswitch.conf's passwd and group lines are exactly "files" or
//     "files systemd": no other source, no [action] item, each line once; an
//     initgroups line, which when present decides a login's supplementary
//     groups in place of the group line, may be absent, and otherwise obeys
//     the same rule;
//  2. the group is the primary group of an account with the operator's uid;
//  3. every account whose primary group it is has the operator's uid (a
//     second name for that uid is the operator);
//  4. every group entry with that gid (duplicates included, as groupadd -o
//     makes) lists no member but the operator's names;
//  5. no systemd userdb drop-in names the group (a NAME.group or GID.group
//     record, or a USER:NAME.membership): an enumeration on Ubuntu 24.04 did
//     not show such a membership, so its presence is not proven either way.
//
// Anything else, including a getent failure or timeout, is not proven, and
// the caller keeps its refusal. Memberships granted outside the name service
// (pam_group, a unit's SupplementaryGroups=, a group password in
// /etc/gshadow) are invisible here; each needs root to set up, and root is
// already trusted: the directory stays writable only by the operator or by
// those root chose.
package privategroup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// getentTimeout bounds each enumeration; a timeout is not proven.
const getentTimeout = 5 * time.Second

// getentLimit bounds an enumeration's answer.
const getentLimit = 16 << 20

// Proof is the answer for one group: proven, or why not.
type Proof struct {
	OK     bool
	Reason string
}

// Sources is where the proof reads the name service; the tests replace it.
type Sources struct {
	// NSSwitch returns /etc/nsswitch.conf.
	NSSwitch func() ([]byte, error)
	// Getent returns `getent DATABASE`, every entry, within its timeout.
	Getent func(ctx context.Context, database string) ([]byte, error)
	// UserdbEntries returns the names in one userdb drop-in directory; a
	// directory that does not exist has none.
	UserdbEntries func(dir string) ([]string, error)
}

// userdbDirs are where systemd reads userdb drop-ins.
var userdbDirs = []string{"/etc/userdb", "/run/userdb", "/run/host/userdb", "/usr/local/lib/userdb", "/usr/lib/userdb"}

// System reads this host's name service.
var System = Sources{
	NSSwitch:      func() ([]byte, error) { return os.ReadFile("/etc/nsswitch.conf") },
	Getent:        runGetent,
	UserdbEntries: readUserdbDir,
}

func readUserdbDir(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	names := make([]string, len(entries))
	for i, entry := range entries {
		names[i] = entry.Name()
	}
	return names, nil
}

// getentPaths are where getent is looked for: never PATH.
var getentPaths = []string{"/usr/bin/getent", "/bin/getent"}

func runGetent(ctx context.Context, database string) ([]byte, error) {
	path := ""
	for _, candidate := range getentPaths {
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			path = candidate
			break
		}
	}
	if path == "" {
		return nil, errors.New("getent is not installed")
	}
	ctx, cancel := context.WithTimeout(ctx, getentTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, database)
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.WaitDelay = time.Second
	var out bytes.Buffer
	cmd.Stdout = &limited{buffer: &out, limit: getentLimit}
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("getent %s did not answer within %s", database, getentTimeout)
		}
		return nil, fmt.Errorf("getent %s: %w", database, err)
	}
	return out.Bytes(), nil
}

type limited struct {
	buffer *bytes.Buffer
	limit  int
}

func (l *limited) Write(p []byte) (int, error) {
	if l.buffer.Len()+len(p) > l.limit {
		return 0, errors.New("the answer is too long")
	}
	return l.buffer.Write(p)
}

// Prove answers whether gid can hold no member but the operator (euid).
func (s Sources) Prove(ctx context.Context, gid, euid uint32) Proof {
	no := func(format string, args ...any) Proof { return Proof{Reason: fmt.Sprintf(format, args...)} }
	conf, err := s.NSSwitch()
	if err != nil {
		return no("/etc/nsswitch.conf cannot be read: %v", err)
	}
	if reason := plainSources(conf); reason != "" {
		return no("%s", reason)
	}
	passwd, err := s.Getent(ctx, "passwd")
	if err != nil {
		return no("the accounts cannot be listed: %v", err)
	}
	names := map[string]bool{}
	primary := false
	for i, line := range lines(passwd) {
		f := strings.Split(line, ":")
		if len(f) < 4 {
			return no("account entry %d is not name:password:uid:gid", i+1)
		}
		uid, e1 := strconv.ParseUint(f[2], 10, 32)
		g, e2 := strconv.ParseUint(f[3], 10, 32)
		if e1 != nil || e2 != nil {
			return no("account entry %d has no numeric uid and gid", i+1)
		}
		if uint32(uid) == euid {
			names[f[0]] = true
			primary = primary || uint32(g) == gid
		} else if uint32(g) == gid {
			return no("the account %s (uid %d) also has group %d as its primary group", f[0], uid, gid)
		}
	}
	if !primary {
		return no("group %d is not your primary group", gid)
	}
	group, err := s.Getent(ctx, "group")
	if err != nil {
		return no("the groups cannot be listed: %v", err)
	}
	groupNames := map[string]bool{}
	for i, line := range lines(group) {
		f := strings.Split(line, ":")
		if len(f) != 4 {
			return no("group entry %d is not name:password:gid:members", i+1)
		}
		g, e := strconv.ParseUint(f[2], 10, 32)
		if e != nil {
			return no("group entry %d has no numeric gid", i+1)
		}
		if uint32(g) != gid {
			continue
		}
		groupNames[f[0]] = true
		for _, member := range strings.Split(f[3], ",") {
			if member = strings.TrimSpace(member); member != "" && !names[member] {
				return no("the group %s (gid %d) also lists %s as a member", f[0], gid, member)
			}
		}
	}
	for _, dir := range userdbDirs {
		names, err := s.UserdbEntries(dir)
		if err != nil {
			return no("the userdb drop-ins in %s cannot be read: %v", dir, err)
		}
		for _, name := range names {
			if named := userdbGroup(name); named != "" && (groupNames[named] || named == strconv.FormatUint(uint64(gid), 10)) {
				return no("the systemd userdb drop-in %s/%s names group %d", dir, name, gid)
			}
		}
	}
	return Proof{OK: true}
}

// userdbGroup is the group a userdb drop-in names: NAME of NAME.group or
// USER:NAME.membership, or "" for any other file.
func userdbGroup(file string) string {
	if group, ok := strings.CutSuffix(file, ".group"); ok {
		return group
	}
	if membership, ok := strings.CutSuffix(file, ".membership"); ok {
		if _, group, ok := strings.Cut(membership, ":"); ok {
			return group
		}
	}
	return ""
}

// plainSources says why nsswitch's passwd or group sources are not exactly
// "files" or "files systemd", or "" when both are.
func plainSources(conf []byte) string {
	seen := map[string]string{}
	for _, line := range lines(conf) {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		db, sources, ok := strings.Cut(line, ":")
		db = strings.TrimSpace(db)
		if !ok || (db != "passwd" && db != "group" && db != "initgroups") {
			continue
		}
		if _, dup := seen[db]; dup {
			return fmt.Sprintf("/etc/nsswitch.conf names %s twice", db)
		}
		seen[db] = strings.Join(strings.Fields(sources), " ")
	}
	for _, db := range []string{"passwd", "group", "initgroups"} {
		sources, ok := seen[db]
		if !ok && db == "initgroups" {
			continue
		}
		if !ok {
			return fmt.Sprintf("/etc/nsswitch.conf names no %s sources", db)
		}
		if sources != "files" && sources != "files systemd" {
			return fmt.Sprintf("the name service reads %s from %q, not only files and systemd", db, sources)
		}
	}
	return ""
}

// lines are the non-empty lines of b.
func lines(b []byte) []string {
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		if line = strings.TrimRight(line, "\r"); strings.TrimSpace(line) != "" {
			out = append(out, line)
		}
	}
	return out
}

// Prove answers for this host now. It reads the name service on every call
// and keeps nothing: a long-lived process (the machine custody owner verifies
// the framework pair on each companion start) must not carry a proof past a
// change of membership.
func Prove(gid, euid uint32) Proof {
	return System.Prove(context.Background(), gid, euid)
}
