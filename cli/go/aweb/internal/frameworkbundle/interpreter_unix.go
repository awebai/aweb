//go:build unix

package frameworkbundle

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const (
	nodeProbeTimeout = 10 * time.Second
	nodeProbeLimit   = 64
	// nodeProbeWaitDelay bounds the wait for the answer pipe after the probe
	// exits or is killed, which a descendant could otherwise hold open.
	nodeProbeWaitDelay = 2 * time.Second
)

// nodeVersionAnswer is what Node prints for --version: v and a release, or a
// pre-release, which is a version found but never in SupportedNode.
var nodeVersionAnswer = regexp.MustCompile(`^v([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)$`)

// maxNodeLinks bounds the links followed from the pinned path to the
// interpreter; a chain longer than any package manager makes is a loop.
const maxNodeLinks = 32

// CheckNode admits the host interpreter at path before it is used for the
// launcher. path is where node was found on PATH, pinned: an absolute path,
// which may be a link its owner moves to each new version, as Homebrew's
// /opt/homebrew/bin/node is (aweb-aeih). It is resolved again at each check,
// and every link on the way is admitted only when the directory that holds
// it, and each one above, passes the ownership and permission rule: that
// directory is what could retarget it. The resolved interpreter must then
// be an executable regular file that passes the same rule, with a version,
// probed with an environment built from nothing, in SupportedNode. The
// Interpreter's Path is the resolved one, which is what runs.
func CheckNode(path string) (Interpreter, error) {
	if !filepath.IsAbs(path) {
		return Interpreter{}, refuse(StepInterpreter, "the interpreter %q is not an absolute path", path)
	}
	path, err := resolveNode(path, uint32(os.Geteuid()))
	if err != nil {
		return Interpreter{}, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return Interpreter{}, refuse(StepInterpreter, "the interpreter %s cannot be read: %v", path, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return Interpreter{}, refuse(StepInterpreter, "the interpreter %s is not an executable regular file", path)
	}
	if err := checkNodeOwnership(path, uint32(os.Geteuid())); err != nil {
		return Interpreter{}, err
	}
	answer, err := probeNodeVersion(path)
	if err != nil {
		return Interpreter{}, err
	}
	found := nodeVersionAnswer.FindStringSubmatch(answer)
	if found == nil {
		return Interpreter{}, refuse(StepInterpreter, "the interpreter %s did not answer a Node.js version to --version (it answered %q)", path, answer)
	}
	version := found[1]
	if !inSupportedRange(version) {
		return Interpreter{}, &Refusal{
			Step:   StepInterpreter,
			Reason: ReasonNodeUnsupported,
			Detail: ReasonNodeUnsupported + ": the framework needs Node.js " + SupportedNode + "; " + path + " is Node.js " + version,
		}
	}
	return Interpreter{Path: path, Version: version}, nil
}

// resolveNode is pinned with every link on the way followed, one name at a
// time as the kernel does, so each directory it passes through is a real
// one. Each link it meets is checked by its directory before it is
// followed (checkNodeLink). A link to nothing names both, and a chain
// longer than maxNodeLinks is refused as a loop.
func resolveNode(pinned string, euid uint32) (string, error) {
	resolved, rest, links, via := "/", strings.Split(filepath.Clean(pinned), "/"), 0, ""
	for len(rest) > 0 {
		name := rest[0]
		rest = rest[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			resolved = filepath.Dir(resolved)
			continue
		}
		next := filepath.Join(resolved, name)
		info, err := os.Lstat(next)
		if errors.Is(err, fs.ErrNotExist) {
			if via != "" {
				return "", refuse(StepInterpreter, "the interpreter %s links to %s, which does not exist", pinned, filepath.Join(append([]string{next}, rest...)...))
			}
			return "", refuse(StepInterpreter, "the interpreter %s does not exist", pinned)
		}
		if err != nil {
			return "", refuse(StepInterpreter, "the interpreter %s cannot be read at %s: %v", pinned, next, err)
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			resolved = next
			continue
		}
		if links++; links > maxNodeLinks {
			return "", refuse(StepInterpreter, "the interpreter %s goes through more than %d links, or a loop of them", pinned, maxNodeLinks)
		}
		if err := checkNodeLink(pinned, next, euid); err != nil {
			return "", err
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", refuse(StepInterpreter, "the interpreter %s cannot be read at %s: %v", pinned, next, err)
		}
		if filepath.IsAbs(target) {
			resolved = "/"
		}
		via = next
		rest = append(strings.Split(target, "/"), rest...)
	}
	return resolved, nil
}

// checkNodeLink applies the ownership and permission rule to the directory
// that holds link and every one above it, with the macOS admin-group
// exception. A link's own mode means nothing; its directory is what lets
// another user replace it.
func checkNodeLink(pinned, link string, euid uint32) error {
	var found nodeProblems
	err := eachControllingDirectory(link, func(dir string, stat syscall.Stat_t) error {
		if stat.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			return refuse(StepOwnership, "the controlling directory %s is not a directory", dir)
		}
		mode, why := nodeDirectoryMode(runtime.GOOS, stat, euid)
		found.addWhy(dir, stat, mode, euid, why)
		return nil
	})
	if err != nil {
		var refusal *Refusal
		if errors.As(err, &refusal) {
			return refuse(StepInterpreter, "the interpreter %s, at its link %s: %s", pinned, link, refusal.Detail)
		}
		return err
	}
	if len(found.said) == 0 {
		return nil
	}
	return refuse(StepInterpreter, "%s", found.refusal(link, euid))
}

// checkNodeOwnership applies the ownership and permission rule to the
// interpreter and every directory above it: owned by the operator or root,
// and writable by neither group nor others, save for a directory's group
// write on macOS (checkNodeDirectory). It names every path that breaks the
// rule in one refusal, with what fixes them, so fixing the first is not
// followed by a refusal for the next.
func checkNodeOwnership(path string, euid uint32) error {
	var stat syscall.Stat_t
	if err := syscall.Lstat(path, &stat); err != nil {
		return refuse(StepInterpreter, "the interpreter %s cannot be read: %v", path, err)
	}
	var found nodeProblems
	found.add(path, stat, uint32(stat.Mode), euid)
	err := eachControllingDirectory(path, func(dir string, stat syscall.Stat_t) error {
		if stat.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			return refuse(StepOwnership, "the controlling directory %s is not a directory", dir)
		}
		mode, why := nodeDirectoryMode(runtime.GOOS, stat, euid)
		found.addWhy(dir, stat, mode, euid, why)
		return nil
	})
	if err != nil {
		var refusal *Refusal
		if errors.As(err, &refusal) {
			return refuse(StepInterpreter, "the interpreter %s: %s", path, refusal.Detail)
		}
		return err
	}
	if len(found.said) == 0 {
		return nil
	}
	return refuse(StepInterpreter, "%s", found.refusal(path, euid))
}

// nodeProblems are the paths of an interpreter that break the ownership
// rule, as said, and how far a command can fix them. Only the operator's
// own paths are given a command, a chmod that clears just the write bits
// the rule refuses: whose any other path should be, and who may change it,
// is not this command's to guess.
type nodeProblems struct {
	said []string
	// clear is, for each chmod argument (go-w, g-w, o-w), the operator's
	// own paths whose refused bits it clears.
	clear map[string][]string
	// others are the paths only someone else may fix.
	others []string
}

// add records what is wrong with path, whose mode is the one the rule reads.
func (n *nodeProblems) add(path string, stat syscall.Stat_t, mode uint32, euid uint32) {
	n.addWhy(path, stat, mode, euid, "")
}

// addWhy is add, with why the directory's group was not accepted as the
// operator's alone (excuseOwnGroup), said when its group write is all that
// is wrong with it.
func (n *nodeProblems) addWhy(path string, stat syscall.Stat_t, mode uint32, euid uint32, why string) {
	ownedBad := stat.Uid != euid && stat.Uid != 0
	refused := mode & 0o022
	switch {
	case ownedBad && refused != 0:
		n.said = append(n.said, fmt.Sprintf("%s is owned by uid %d and writable by another user (mode %s)", path, stat.Uid, fileMode(stat)))
	case ownedBad:
		n.said = append(n.said, fmt.Sprintf("%s is owned by uid %d", path, stat.Uid))
	case refused == 0o020 && why != "":
		n.said = append(n.said, fmt.Sprintf("%s is writable by another user (mode %s): %s", path, fileMode(stat), why))
	case refused != 0:
		n.said = append(n.said, fmt.Sprintf("%s is writable by another user (mode %s)", path, fileMode(stat)))
	default:
		return
	}
	// A sticky directory is shared by design, as a scratch directory every
	// user writes in is: never a command's target, whoever owns it, root
	// included.
	if stat.Uid != euid || uint32(stat.Mode)&syscall.S_ISVTX != 0 {
		n.others = append(n.others, path)
		return
	}
	arg := map[uint32]string{0o022: "go-w", 0o020: "g-w", 0o002: "o-w"}[refused]
	if n.clear == nil {
		n.clear = map[string][]string{}
	}
	n.clear[arg] = append(n.clear[arg], path)
}

// commands are the chmods that fix the operator's own paths, one a line.
func (n *nodeProblems) commands() []string {
	var commands []string
	for _, arg := range []string{"o-w", "g-w", "go-w"} {
		if paths := n.clear[arg]; len(paths) > 0 {
			commands = append(commands, "chmod "+arg+" "+shellWords(paths))
		}
	}
	return commands
}

// refusal is the interpreter's refusal: every offending path on a line of
// its own, then each command alone on its line, and prose last, so nothing
// is pasted with a command.
func (n *nodeProblems) refusal(path string, euid uint32) string {
	var b strings.Builder
	fmt.Fprintf(&b, "the interpreter %s is in files another user could change:\n", path)
	for _, line := range n.said {
		fmt.Fprintf(&b, "  %s\n", line)
	}
	fmt.Fprintf(&b, "Each must be owned by you (uid %d) or root, and writable only by its owner.", euid)
	if commands := n.commands(); len(commands) > 0 {
		b.WriteString(" Yours are fixed by:\n")
		for _, command := range commands {
			fmt.Fprintf(&b, "  %s\n", command)
		}
		if len(n.others) == 0 {
			b.WriteString("Then run this again.")
		}
	}
	if len(n.others) > 0 {
		if len(n.clear) > 0 {
			b.WriteString("For the others, use")
		} else {
			b.WriteString(" Use")
		}
		b.WriteString(" a Node.js you installed yourself in a place only you or root can change, such as the download from https://nodejs.org/en/download, or ask whoever administers them to restore their owner and permissions.")
	}
	return b.String()
}

// shellWords is paths as one shell command's arguments, each quoted only
// when it needs to be.
func shellWords(paths []string) string {
	words := make([]string, len(paths))
	for i, path := range paths {
		if path != "" && strings.Trim(path, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-+@:,") == "" {
			words[i] = path
		} else {
			words[i] = "'" + strings.ReplaceAll(path, "'", `'\''`) + "'"
		}
	}
	return strings.Join(words, " ")
}

// macOSAdminGroup is macOS's admin group, which Homebrew gives write to the
// directories above the Node.js it installs.
const macOSAdminGroup = 80

// checkNodeDirectory is the ownership rule for a directory above the
// interpreter: the bundle's, except that on macOS the admin group may write
// it, because an admin there can become root, whom the rule trusts.
func checkNodeDirectory(goos, dir string, stat syscall.Stat_t, euid uint32) error {
	if goos == "darwin" && stat.Gid == macOSAdminGroup {
		stat.Mode &^= syscall.S_IWGRP
	}
	return checkControllingDirectoryOn(goos, dir, stat, euid)
}

// nodeDirectoryMode is the mode the rule reads for a directory above the
// interpreter: on macOS without the admin group's write, on Linux without
// the write of a group proven to be the operator's alone (excuseOwnGroup),
// and why a group was not accepted as that.
func nodeDirectoryMode(goos string, stat syscall.Stat_t, euid uint32) (uint32, string) {
	mode := uint32(stat.Mode)
	if goos == "darwin" && stat.Gid == macOSAdminGroup {
		mode &^= syscall.S_IWGRP
	}
	return excuseOwnGroup(goos, stat, euid, mode)
}

// probeNodeVersion runs path --version with no environment, no input, the
// filesystem root as its directory, a time limit and a bounded answer, and
// returns the answer as printed, such as v22.13.0.
func probeNodeVersion(path string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), nodeProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--version")
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.WaitDelay = nodeProbeWaitDelay
	var stdout bytes.Buffer
	cmd.Stdout = &limitedBuffer{buffer: &stdout, limit: nodeProbeLimit}
	if err := cmd.Run(); err != nil {
		return "", refuse(StepInterpreter, "the interpreter %s did not answer --version: %v", path, err)
	}
	return strings.TrimSuffix(stdout.String(), "\n"), nil
}

// limitedBuffer fails a write past its limit, which ends the probe.
type limitedBuffer struct {
	buffer *bytes.Buffer
	limit  int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buffer.Len()+len(p) > l.limit {
		return 0, errors.New("the version answer is longer than 64 bytes")
	}
	return l.buffer.Write(p)
}
