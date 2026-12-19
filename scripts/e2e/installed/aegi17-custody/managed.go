package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"time"

	"github.com/awebai/aw/aweb/internal/wakeservice"
	"golang.org/x/sys/unix"
)

func serveManagedCustody(ctx context.Context) error {
	if len(os.Args) != 1 {
		return errors.New("the installed custody companion takes no arguments")
	}
	parent, err := managedCustodyParent(ctx)
	if err != nil {
		return err
	}
	var info unix.Stat_t
	if err := unix.Fstat(3, &info); err != nil || info.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return errors.New("the installed custody companion needs its machine unit socket")
	}
	file := os.NewFile(3, "machine custody owner")
	if file == nil {
		return errors.New("the installed custody companion needs its machine unit")
	}
	conn, err := net.FileConn(file)
	_ = file.Close()
	if err != nil {
		return err
	}
	defer conn.Close()
	owner, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("the installed custody companion needs a private machine unit socket")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	interrupt := context.AfterFunc(ctx, func() { _ = owner.Close() })
	defer interrupt()
	if err := verifyManagedCustodyPeer(owner, parent); err != nil {
		return err
	}
	if err := owner.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	input := bufio.NewReaderSize(owner, 8193)
	line, err := input.ReadSlice('\n')
	if err != nil {
		return errors.New("the machine unit did not send a bounded custody binding")
	}
	binding, err := readResidentBinding(bytes.NewReader(line))
	if err != nil {
		return err
	}
	if err := owner.SetReadDeadline(time.Time{}); err != nil {
		return err
	}
	// The unit owns the companion's lifetime. A unit exit closes the pipe
	// even when the service manager cannot deliver a signal to the child.
	go func() {
		_, _ = io.Copy(io.Discard, input)
		cancel()
	}()
	return serveResidentCustody(ctx, binding)
}

func managedCustodyParent(ctx context.Context) (int, error) {
	refused := errors.New("resident custody requires its paired machine unit process")
	self, err := os.Executable()
	if err != nil {
		return 0, err
	}
	self, err = filepath.EvalSymlinks(self)
	if err != nil {
		return 0, err
	}
	parent := os.Getppid()
	executable, err := permanentForegroundExecutable(parent)
	if err != nil || executable != filepath.Join(filepath.Dir(filepath.Dir(self)), "aweb") {
		return 0, refused
	}
	current, err := user.Current()
	if err != nil {
		return 0, err
	}
	host := wakeservice.Host{
		GOOS: runtime.GOOS, UID: os.Getuid(), User: current.Username, Home: current.HomeDir, Systemd: wakeservice.SystemdRuns,
	}
	if err := (wakeservice.Service{Host: host}).VerifyManagedPID(ctx, parent, executable); err != nil {
		return 0, err
	}
	return parent, nil
}

func verifyManagedCustodyPeer(conn *net.UnixConn, parent int) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var peer int
	var peerErr error
	if err := raw.Control(func(fd uintptr) {
		peer, peerErr = permanentForegroundPeer(int(fd))
	}); err != nil || peerErr != nil || peer != parent {
		return errors.New("the custody socket does not belong to its paired machine unit")
	}
	return nil
}
