//go:build !unix

package main

import (
	"io"
	"net"
	"os"
)

// The permanent foreground needs a Unix socket pair and a native descendant
// that keeps the framework's PID; elsewhere a permanent run is refused.

const foregroundOwnerChild = "--internal-permanent-foreground-owner"

type permanentForegroundStartup struct {
	Verb        string `json:"verb"`
	Target      string `json:"target"`
	Home        string `json:"home"`
	Interpreter string `json:"interpreter"`
	Bootstrap   string `json:"bootstrap"`
}

func foregroundExecEnv() []string { return os.Environ() }

func startPermanentForegroundOwner(permanentForegroundStartup) (int, func(), error) {
	return 0, nil, refuse("permanent_foreground_unavailable", "A permanent run needs a Unix platform.")
}

func permanentForegroundExecEnv(int) []string { return os.Environ() }

func nativeForegroundOwner(io.Reader) error {
	return refuse("permanent_foreground_unavailable", "A permanent run needs a Unix platform.")
}

func attachedPermanentForeground([]string, io.Writer) (bool, error) { return false, nil }

func foregroundConnectionPeer(*net.UnixConn) (int, error) {
	return 0, refuse("permanent_foreground_unavailable", "A permanent run needs a Unix platform.")
}
