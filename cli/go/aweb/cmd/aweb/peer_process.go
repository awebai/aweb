package main

import "net"

// foregroundConnectionPeer is the process at the other end of conn.
func foregroundConnectionPeer(conn *net.UnixConn) (int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var peer int
	var peerErr error
	if err := raw.Control(func(fd uintptr) { peer, peerErr = socketPeer(int(fd)) }); err != nil {
		return 0, err
	}
	return peer, peerErr
}
