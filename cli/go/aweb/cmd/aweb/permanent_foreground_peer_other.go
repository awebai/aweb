//go:build !darwin && !linux

package main

import "errors"

var errForegroundPeerUnsupported = errors.New("permanent foreground peer verification is unavailable on this platform")

func permanentForegroundPeer(int) (int, error)          { return 0, errForegroundPeerUnsupported }
func permanentForegroundExecutable(int) (string, error) { return "", errForegroundPeerUnsupported }
func permanentForegroundParent(int) (int, error)        { return 0, errForegroundPeerUnsupported }
