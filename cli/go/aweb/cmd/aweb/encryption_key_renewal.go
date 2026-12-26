package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// renewEncryptionKeyOf is renewEncryptionKey for the identity of home that
// signing, did and stableID are, published by publish. It reports whether a
// renewal was saved.
func renewEncryptionKeyOf(home standinghome.Home, signing ed25519.PrivateKey, did, stableID string, force bool, publish func(*awid.EncryptionKeyAssertion) error) (bool, error) {
	var renewal *standinghome.Renewal
	err := withHomeLock(home, func() error {
		var err error
		renewal, err = standinghome.PrepareRenewal(home.Root, signing, did, stableID, force, time.Now())
		return err
	})
	if errors.Is(err, awconfig.ErrLockUnavailable) || (err == nil && renewal == nil) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := publish(renewal.Assertion); err != nil {
		return false, err
	}
	return true, withHomeLock(home, func() error {
		return standinghome.SaveRenewal(home.Root, renewal, time.Now())
	})
}

// withHomeLock runs write holding the home's lock exclusively, as every
// writer of a standing home does (docs/design/aweb-cli.md section 3.1).
func withHomeLock(home standinghome.Home, write func() error) error {
	lock, err := awconfig.TryLockExistingExclusive(filepath.Join(home.Root, standinghome.MarkerFile))
	if err != nil {
		return fmt.Errorf("lock %s: %w", filepath.ToSlash(home.Root), err)
	}
	defer lock.Close()
	return write()
}
