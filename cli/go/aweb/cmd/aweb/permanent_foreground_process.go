//go:build unix

package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/awebai/aw/aweb/internal/standinghome"
	"golang.org/x/sys/unix"
)

const (
	foregroundOwnerChild = "--internal-permanent-foreground-owner"
	foregroundOwnerFD    = "_AWEB_PERMANENT_FOREGROUND_FD"
	foregroundFrameLimit = 2 * seatBindingInputMaxBytes
	foregroundWait       = 60 * time.Second
)

type permanentForegroundStartup struct {
	Verb        string `json:"verb"`
	Target      string `json:"target"`
	Home        string `json:"home"`
	Interpreter string `json:"interpreter"`
	Bootstrap   string `json:"bootstrap"`
}

type permanentForegroundFrame struct {
	ID        string          `json:"id"`
	Operation string          `json:"operation"`
	Request   json.RawMessage `json:"request"`
}

type permanentForegroundAnswer struct {
	ID     string          `json:"id"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

func foregroundExecEnv() []string {
	var env []string
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, foregroundOwnerFD+"=") {
			env = append(env, entry)
		}
	}
	return env
}

// Start the native descendant before replacing the foreground process. The
// resident locator goes only through this native child's startup stdin. The
// framework gets one anonymous stream and retains the original PID.
func startPermanentForegroundOwner(startup permanentForegroundStartup) (int, func(), error) {
	executable, err := os.Executable()
	if err != nil {
		return -1, nil, err
	}
	dir, err := os.MkdirTemp("", "aweb-owner-")
	if err != nil {
		return -1, nil, err
	}
	defer os.Remove(dir)
	startup.Bootstrap = filepath.Join(dir, "owner")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: startup.Bootstrap, Net: "unix"})
	if err != nil {
		return -1, nil, err
	}
	defer listener.Close()
	if err := listener.SetDeadline(time.Now().Add(foregroundWait)); err != nil {
		return -1, nil, err
	}
	bootstrap, err := json.Marshal(startup)
	if err != nil {
		return -1, nil, err
	}
	child := exec.Command(executable, foregroundOwnerChild)
	child.Env = foregroundExecEnv()
	child.Stdin = strings.NewReader(string(bootstrap))
	child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := child.Start(); err != nil {
		return -1, nil, err
	}
	done := make(chan struct{})
	go func() {
		_ = child.Wait()
		_ = listener.Close()
		close(done)
	}()
	cancel := func() {
		_ = child.Process.Kill()
		<-done
	}
	ready, err := listener.AcceptUnix()
	if err != nil {
		cancel()
		return -1, nil, err
	}
	defer ready.Close()
	pid, err := foregroundConnectionPeer(ready)
	if err != nil || pid != child.Process.Pid {
		cancel()
		return -1, nil, invalidForegroundOperation()
	}
	if err := ready.SetReadDeadline(time.Now().Add(foregroundWait)); err != nil {
		cancel()
		return -1, nil, err
	}
	var acknowledged [1]byte
	if _, err := io.ReadFull(ready, acknowledged[:]); err != nil || acknowledged[0] != 1 {
		cancel()
		return -1, nil, refuse("permanent_owner_unavailable", "The native owner could not reopen the selected person and resident.")
	}
	socket, err := ready.File()
	if err != nil {
		cancel()
		return -1, nil, err
	}
	defer socket.Close()
	fd, err := unix.FcntlInt(socket.Fd(), unix.F_DUPFD, 10)
	if err != nil {
		cancel()
		return -1, nil, err
	}
	return fd, func() {
		_ = unix.Close(fd)
		cancel()
	}, nil
}

func nativeForegroundOwner(input io.Reader) error {
	parent := os.Getppid()
	parentExecutable, err := permanentForegroundExecutable(parent)
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	self, err = filepath.EvalSymlinks(self)
	if err != nil || self != parentExecutable {
		return invalidForegroundOperation()
	}
	var startup permanentForegroundStartup
	if err := json.NewDecoder(io.LimitReader(input, foregroundFrameLimit)).Decode(&startup); err != nil {
		return err
	}
	if (startup.Verb != "spawn" && startup.Verb != "retire") || startup.Target == "" ||
		!filepath.IsAbs(startup.Home) || !filepath.IsAbs(startup.Interpreter) || !filepath.IsAbs(startup.Bootstrap) {
		return invalidForegroundOperation()
	}
	dialer := net.Dialer{Timeout: foregroundWait}
	conn, err := dialer.Dial("unix", startup.Bootstrap)
	if err != nil {
		return err
	}
	connected := conn.(*net.UnixConn)
	defer connected.Close()
	pid, err := foregroundConnectionPeer(connected)
	if err != nil || pid != parent {
		return invalidForegroundOperation()
	}
	home, err := standinghome.Resolve("", &startup.Home)
	if err != nil {
		return err
	}
	var custody permanentForegroundCustody
	if startup.Verb == "spawn" {
		companion := filepath.Join(filepath.Dir(self), "framework", "aweb-resident-custody")
		if info, err := os.Lstat(companion); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o100 != 0 {
			custody = foregroundMachineCustody
		}
	}
	open, err := newPermanentForegroundOwner(home, custody)
	if err != nil {
		return err
	}
	if _, err := connected.Write([]byte{1}); err != nil {
		return err
	}
	checkKernel := func() error {
		if os.Getppid() != parent {
			return invalidForegroundOperation()
		}
		path, err := permanentForegroundExecutable(parent)
		if err != nil || path != startup.Interpreter {
			return invalidForegroundOperation()
		}
		return nil
	}
	exchange := permanentForegroundExchange{verb: startup.Verb, target: startup.Target}
	exchange.open = func(ctx context.Context, op string) (permanentRunOwner, error) {
		if err := checkKernel(); err != nil {
			return permanentRunOwner{}, err
		}
		owner, err := open(ctx, op)
		if err != nil {
			return permanentRunOwner{}, err
		}
		verifyPerson := owner.confirmActor
		owner.confirmActor = func() error {
			if err := checkKernel(); err != nil {
				return err
			}
			return verifyPerson()
		}
		return owner, nil
	}
	return servePermanentForeground(connected, func(ctx context.Context, frame permanentForegroundFrame) (any, error) {
		return exchange.run(ctx, frame.Operation, frame.Request)
	})
}

func foregroundConnectionPeer(conn *net.UnixConn) (int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var peer int
	var peerErr error
	if err := raw.Control(func(fd uintptr) { peer, peerErr = permanentForegroundPeer(int(fd)) }); err != nil {
		return 0, err
	}
	return peer, peerErr
}

func servePermanentForeground(conn net.Conn, execute func(context.Context, permanentForegroundFrame) (any, error)) error {
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(nil, foregroundFrameLimit)
	for scanner.Scan() {
		var frame permanentForegroundFrame
		if err := json.Unmarshal(scanner.Bytes(), &frame); err != nil {
			return err
		}
		if frame.ID == "" {
			return invalidForegroundOperation()
		}
		ctx, cancel := context.WithTimeout(context.Background(), foregroundWait)
		result, err := execute(ctx, frame)
		cancel()
		answer := permanentForegroundAnswer{ID: frame.ID}
		if err != nil {
			answer.Error = err.Error()
		} else {
			answer.Result, err = json.Marshal(result)
			if err != nil {
				return err
			}
		}
		if err := json.NewEncoder(conn).Encode(answer); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func attachedPermanentForeground(args []string, out io.Writer) (bool, error) {
	if len(args) != 6 || args[0] != "id" || args[1] != "permanent-run" ||
		args[3] != "--request-json" || args[4] != "-" || args[5] != "--json" {
		return false, nil
	}
	peer, err := permanentForegroundPeer(3)
	if err != nil || peer <= 1 {
		// The closed ordinary route and the regular-file test fixture continue
		// to use their existing command registration.
		return false, nil
	}
	// A connected socket must name the actual native peer. A socket created
	// by Node or an unrelated process cannot return an owner acknowledgement.
	executable, err := permanentForegroundExecutable(peer)
	self, selfErr := os.Executable()
	if selfErr == nil {
		self, selfErr = filepath.EvalSymlinks(self)
	}
	if err != nil || selfErr != nil || executable != self || !foregroundChildOfOwner(peer) {
		return true, invalidForegroundOperation()
	}
	sock := os.NewFile(3, "foreground-framework")
	conn, err := net.FileConn(sock)
	sock.Close()
	if err != nil {
		return true, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(foregroundWait)); err != nil {
		return true, err
	}
	request, err := io.ReadAll(io.LimitReader(os.Stdin, seatBindingInputMaxBytes+1))
	if err != nil {
		return true, err
	}
	if len(request) > seatBindingInputMaxBytes {
		return true, usage("permanent run request exceeds the input limit")
	}
	id := rand.Text()
	if err := json.NewEncoder(conn).Encode(permanentForegroundFrame{ID: id, Operation: args[2], Request: request}); err != nil {
		return true, err
	}
	var answer permanentForegroundAnswer
	if err := json.NewDecoder(io.LimitReader(conn, foregroundFrameLimit)).Decode(&answer); err != nil {
		return true, err
	}
	if answer.ID != id {
		return true, invalidForegroundOperation()
	}
	if answer.Error != "" {
		return true, refuse("permanent_run_unavailable", "%s", answer.Error)
	}
	if len(answer.Result) == 0 {
		return true, fmt.Errorf("the native permanent owner returned no result")
	}
	return true, json.NewEncoder(out).Encode(answer.Result)
}

func foregroundChildOfOwner(owner int) bool {
	kernel, err := permanentForegroundParent(owner)
	node, nodeErr := hostNode()
	if err != nil || nodeErr != nil || kernel <= 1 {
		return false
	}
	verified, err := permanentForegroundExecutable(kernel)
	if err != nil || verified != node {
		return false
	}
	parent := os.Getppid()
	if parent == kernel {
		return true
	}
	path, err := permanentForegroundExecutable(parent)
	if err != nil || path != node {
		return false
	}
	grandparent, err := permanentForegroundParent(parent)
	return err == nil && grandparent == kernel
}

func permanentForegroundExecEnv(fd int) []string {
	return append(foregroundExecEnv(), foregroundOwnerFD+"="+strconv.Itoa(fd))
}
