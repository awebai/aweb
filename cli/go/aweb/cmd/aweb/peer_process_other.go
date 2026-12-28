//go:build !darwin && !linux

package main

import "errors"

var errPeerUnsupported = errors.New("peer verification is unavailable on this platform")

func socketPeer(int) (int, error)           { return 0, errPeerUnsupported }
func processExecutable(int) (string, error) { return "", errPeerUnsupported }
