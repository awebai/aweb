package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
)

func TestASocketNamesTheProcessAtItsOtherEnd(t *testing.T) {
	socket := &net.UnixAddr{Name: filepath.Join(frameworktest.Dir(t), "owner"), Net: "unix"}
	listener, err := net.ListenUnix("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialUnix("unix", nil, socket)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	pid, err := foregroundConnectionPeer(conn)
	if err != nil || pid != os.Getpid() {
		t.Fatalf("creator = %d, %v, want %d", pid, err, os.Getpid())
	}
	path, err := processExecutable(pid)
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	self, err = filepath.EvalSymlinks(self)
	if err != nil || path != self {
		t.Fatalf("creator executable = %q, want %q (%v)", path, self, err)
	}
	file, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := socketPeer(int(file.Fd())); err == nil {
		t.Fatal("a regular file authenticated as a connected foreground process")
	}
}
