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

// CheckNode admits the host interpreter at path before it is used for the
// launcher: an absolute canonical path (a path that now resolves elsewhere is
// retargeted), an executable regular file that passes the ownership and
// permission rule, and a version, probed with an environment built from
// nothing, in SupportedNode.
func CheckNode(path string) (Interpreter, error) {
	if !filepath.IsAbs(path) {
		return Interpreter{}, refuse(StepInterpreter, "the interpreter %q is not an absolute path", path)
	}
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Interpreter{}, refuse(StepInterpreter, "the interpreter %s does not exist", path)
	}
	if err != nil {
		return Interpreter{}, refuse(StepInterpreter, "the interpreter %s cannot be read: %v", path, err)
	}
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil {
		return Interpreter{}, refuse(StepInterpreter, "the interpreter %s cannot be resolved: %v", path, err)
	}
	if canonical != filepath.Clean(path) {
		return Interpreter{}, refuse(StepInterpreter, "the interpreter %s is not its canonical path: it resolves to %s", path, canonical)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return Interpreter{}, refuse(StepInterpreter, "the interpreter %s is not an executable regular file", path)
	}
	if err := checkNodeOwnership(path, uint32(os.Geteuid()), operatorHome()); err != nil {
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

// checkNodeOwnership applies the ownership and permission rule to the
// interpreter and every directory above it: owned by the operator or root,
// and writable by neither group nor others, save for a directory's group
// write on macOS (checkNodeDirectory). It names every path that breaks the
// rule in one refusal, with what fixes them, so fixing the first is not
// followed by a refusal for the next. home is the operator's home, whose
// paths are the operator's to own.
func checkNodeOwnership(path string, euid uint32, home string) error {
	var stat syscall.Stat_t
	if err := syscall.Lstat(path, &stat); err != nil {
		return refuse(StepInterpreter, "the interpreter %s cannot be read: %v", path, err)
	}
	var found nodeProblems
	found.add(path, stat, uint32(stat.Mode), euid, home)
	err := eachControllingDirectory(path, func(dir string, stat syscall.Stat_t) error {
		if stat.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			return refuse(StepOwnership, "the controlling directory %s is not a directory", dir)
		}
		found.add(dir, stat, nodeDirectoryMode(runtime.GOOS, stat), euid, home)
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
	detail := fmt.Sprintf("the interpreter %s is in files another user could change: %s. Each must be owned by you (uid %d) or root, and writable only by its owner.", path, strings.Join(found.said, "; "), euid)
	if fix := found.fix(euid); fix != "" {
		detail += " Fix them, then run this again: " + fix + "."
	}
	if len(found.private) > 0 {
		detail += " Only their owner may use " + shellWords(found.private) + ", so giving them to root would lock you out: install Node.js as yourself instead, from https://nodejs.org/en/download."
	}
	return refuse(StepInterpreter, "%s", detail)
}

// operatorHome is the operator's home directory, canonical, or "" when it
// cannot be named.
func operatorHome() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	if home, err = filepath.EvalSymlinks(home); err != nil {
		return ""
	}
	return home
}

// nodeProblems are the paths of an interpreter that break the ownership
// rule, as said and as the commands that fix them need them.
type nodeProblems struct {
	said []string
	// toRoot are paths another user owns that anyone may use, outside the
	// operator's home: root's, as a system install is. toOperator are those
	// in the operator's home. private are the rest, which only their owner
	// may use: given to root they would lock the operator out.
	toRoot, toOperator, private []string
	// clear is, for each chmod argument (go-w, g-w, o-w), the paths whose
	// refused write bits it clears; asRoot holds those the operator will
	// not own.
	clear  map[string][]string
	asRoot map[string]bool
}

// add records what is wrong with path, whose mode is the one the rule reads.
func (n *nodeProblems) add(path string, stat syscall.Stat_t, mode uint32, euid uint32, home string) {
	ownedBad := stat.Uid != euid && stat.Uid != 0
	refused := mode & 0o022
	switch {
	case ownedBad && refused != 0:
		n.said = append(n.said, fmt.Sprintf("%s is owned by uid %d and writable by another user (mode %s)", path, stat.Uid, fileMode(stat)))
	case ownedBad:
		n.said = append(n.said, fmt.Sprintf("%s is owned by uid %d", path, stat.Uid))
	case refused != 0:
		n.said = append(n.said, fmt.Sprintf("%s is writable by another user (mode %s)", path, fileMode(stat)))
	}
	owner := stat.Uid
	if ownedBad {
		switch {
		case home != "" && home != "/" && (path == home || strings.HasPrefix(path, home+"/")):
			n.toOperator, owner = append(n.toOperator, path), euid
		case uint32(stat.Mode)&0o005 == 0o005:
			n.toRoot, owner = append(n.toRoot, path), 0
		default:
			n.private = append(n.private, path)
			return
		}
	}
	if refused != 0 {
		arg := map[uint32]string{0o022: "go-w", 0o020: "g-w", 0o002: "o-w"}[refused]
		if n.clear == nil {
			n.clear, n.asRoot = map[string][]string{}, map[string]bool{}
		}
		n.clear[arg] = append(n.clear[arg], path)
		if owner != euid {
			n.asRoot[arg] = true
		}
	}
}

// fix is the commands that make every recorded path pass, save the private
// ones, which no command here should change.
func (n *nodeProblems) fix(euid uint32) string {
	var commands []string
	if len(n.toRoot) > 0 {
		commands = append(commands, "sudo chown root "+shellWords(n.toRoot))
	}
	if len(n.toOperator) > 0 {
		commands = append(commands, fmt.Sprintf("sudo chown %d %s", euid, shellWords(n.toOperator)))
	}
	for _, arg := range []string{"o-w", "g-w", "go-w"} {
		if paths := n.clear[arg]; len(paths) > 0 {
			chmod := "chmod " + arg + " " + shellWords(paths)
			if n.asRoot[arg] {
				chmod = "sudo " + chmod
			}
			commands = append(commands, chmod)
		}
	}
	return strings.Join(commands, " && ")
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
	return checkControllingDirectory(dir, stat, euid)
}

// nodeDirectoryMode is the mode the rule reads for a directory above the
// interpreter: on macOS without the admin group's write.
func nodeDirectoryMode(goos string, stat syscall.Stat_t) uint32 {
	mode := uint32(stat.Mode)
	if goos == "darwin" && stat.Gid == macOSAdminGroup {
		mode &^= syscall.S_IWGRP
	}
	return mode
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
