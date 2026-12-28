package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// renewEncryptionKeyOf is renewEncryptionKey for the identity of home that
// signing, did and stableID are, published by publish. It reports whether a
// renewal was saved. A home that somebody else held all the while is
// awconfig.ErrLockUnavailable: whether a renewal is due isn't known then.
func renewEncryptionKeyOf(home standinghome.Home, signing ed25519.PrivateKey, did, stableID string, force bool, publish func(*awid.EncryptionKeyAssertion) error) (bool, error) {
	var renewal *standinghome.Renewal
	err := withHomeLock(home, func() error {
		var err error
		renewal, err = standinghome.PrepareRenewal(home.Root, signing, did, stableID, force, time.Now())
		return err
	})
	if err != nil || renewal == nil {
		return false, err
	}
	if err := publish(renewal.Assertion); err != nil {
		return false, err
	}
	return true, withHomeLock(home, func() error {
		return standinghome.SaveRenewal(home.Root, renewal, time.Now())
	})
}

// withHomeLock runs write holding the home's lock (lockHome).
func withHomeLock(home standinghome.Home, write func() error) error {
	lock, err := lockHome(home)
	if err != nil {
		return err
	}
	defer lock.Close()
	return write()
}

// lockHome takes the home's lock exclusively, as every writer of a standing
// home does (docs/design/aweb-cli.md section 3.1). A writer holds it for
// moments, and an agent's keeper writes at any time, so it waits for one as a
// reader does.
func lockHome(home standinghome.Home) (io.Closer, error) {
	for until := time.Now().Add(homeLockWait); ; time.Sleep(20 * time.Millisecond) {
		lock, err := awconfig.TryLockExistingExclusive(filepath.Join(home.Root, standinghome.MarkerFile))
		if err == nil {
			return lock, nil
		}
		if !errors.Is(err, awconfig.ErrLockUnavailable) {
			return nil, fmt.Errorf("lock %s: %w", filepath.ToSlash(home.Root), err)
		}
		if time.Now().After(until) {
			return nil, fmt.Errorf("another aweb command is writing to %s; run the same command again: %w", filepath.ToSlash(home.Root), err)
		}
	}
}

// homeLockWait is standinghome's credentialCaptureWait, for a writer.
const homeLockWait = 2 * time.Second
