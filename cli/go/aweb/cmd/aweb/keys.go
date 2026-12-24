package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// cannotEncrypt says why this client cannot encrypt a mail, or is empty when
// it can. A person can: their key is derived when a mail needs it
// (preparePersonKey), so the client holds none before. For them, and for a
// seat that only reads for a person, prepareToEncrypt has the answer.
func (c messaging) cannotEncrypt() string {
	if c.person != nil || c.seatReadsOnly {
		return ""
	}
	return c.Client.Client.E2EESendUnavailable()
}

// prepareToEncrypt makes the home's encryption key ready for a new encrypted
// send and sets it on the client, as aw's ensureE2EEKeyReadyForSend does
// (cli/go/cmd/aw/mail.go:675-690): prepareEncryptionKey in aw's
// publish-if-needed mode, and a send refused when no discovery target has the
// key.
func (c *messaging) prepareToEncrypt(ctx context.Context) error {
	if c.person != nil {
		return c.preparePersonKey(ctx)
	}
	if c.seatReadsOnly {
		return errReadingSeat
	}
	if c.Home.State == standinghome.StateGrantSeat {
		return usage("a grant seat encrypts through its resident's custody service, which aweb does not serve yet; send in plaintext, or from the resident's own standing home")
	}
	out, assertion, err := c.prepareEncryptionKey(ctx, false, true)
	if err != nil {
		return err
	}
	if len(out.Published) == 0 && !out.registryCurrent {
		return errors.New("E2E messaging requires a published encryption key; no public discovery target was available; pass --plaintext only for explicit server-readable messaging")
	}
	key, err := standinghome.LoadActiveEncryptionKey(c.Home.Root)
	if err != nil {
		return err
	}
	if key.Assertion.Signature != assertion.Signature {
		return fmt.Errorf("the encryption key of %s changed while it was published; run the command again", filepath.ToSlash(c.Home.Root))
	}
	configureE2EEForRead(c.Client, c.Home, true, &key)
	c.Keys = &key
	return nil
}

// keyOutput is aw's idEncryptionKeyOutput (cli/go/cmd/aw/id_encryption_key.go),
// the answer of id encryption-key setup, rotate and show.
type keyOutput struct {
	Status         string   `json:"status"`
	KeyID          string   `json:"key_id,omitempty"`
	PublicKey      string   `json:"public_key,omitempty"`
	PrivateKey     string   `json:"private_key_path,omitempty"`
	StatePath      string   `json:"state_path,omitempty"`
	AssertionPath  string   `json:"assertion_path,omitempty"`
	Published      []string `json:"published,omitempty"`
	PublishSkipped []string `json:"publish_skipped,omitempty"`
	Warning        string   `json:"warning,omitempty"`

	registryCurrent bool
}

// prepareEncryptionKey is aw's prepareIdentityEncryptionKeyForDir
// (cli/go/cmd/aw/id_encryption_key.go:194-330) on the standing home. Unless
// rotating, an expiring assertion is renewed first. Then:
//   - the key is created when the home has none, or a new one made active
//     when rotating;
//   - an assertion that names another identity binding is re-signed;
//   - otherwise the active assertion must be valid for this identity now.
//
// The key is then published, if needed or always as ifNeeded says, and
// recorded as published.
//
// What differs from aw: the home's writes hold standing-home.json
// exclusively, as every writer of the home does (Antares f164b549), and that
// lock is never held across the publication, since readers wait for it only
// briefly. The key is prepared under the lock, published without it, and its
// publication is recorded under the lock again, only while the published
// assertion is still the active one. Publication goes only to the home's
// pinned registry and its checked service.
func (c *messaging) prepareEncryptionKey(ctx context.Context, rotate, ifNeeded bool) (keyOutput, *awid.EncryptionKeyAssertion, error) {
	if !rotate {
		// A binding mismatch is left for the re-signing below.
		if err := c.renewEncryptionKey(ctx, true); err != nil && !shouldRefreshEncryptionKeyForIdentityBinding(err) {
			return keyOutput{}, nil, err
		}
	}
	status, assertion, err := c.prepareLocalKey(ctx, rotate)
	if err != nil {
		return keyOutput{}, nil, err
	}
	published, skipped, registryCurrent, err := c.publishEncryptionKey(ctx, assertion, ifNeeded)
	if err != nil {
		return keyOutput{}, nil, err
	}
	if len(published) > 0 {
		if err := withHomeLock(c.Home, func() error {
			return standinghome.RecordEncryptionKeyPublished(c.Home.Root, assertion, time.Now())
		}); err != nil {
			return keyOutput{}, nil, err
		}
	}
	privateKey, assertionPath := standinghome.EncryptionKeyFiles(c.Home.Root, assertion.EncryptionKeyID)
	return keyOutput{
		Status:          status,
		KeyID:           assertion.EncryptionKeyID,
		PublicKey:       assertion.EncryptionPublicKey,
		PrivateKey:      privateKey,
		StatePath:       filepath.Join(c.Home.Root, standinghome.KeyringFile),
		AssertionPath:   assertionPath,
		Published:       published,
		PublishSkipped:  skipped,
		Warning:         encryptionKeyBackupWarning(c.Home),
		registryCurrent: registryCurrent,
	}, assertion, nil
}

// prepareLocalKey is the local half of prepareEncryptionKey, under the home
// lock. Its status is aw's: created, rotated, rebound or published.
func (c *messaging) prepareLocalKey(ctx context.Context, rotate bool) (string, *awid.EncryptionKeyAssertion, error) {
	return prepareLocalEncryptionKey(ctx, c.Home, c.SigningKey(), c.DID(), c.StableID(), rotate)
}

// prepareLocalEncryptionKey is prepareLocalKey for the identity of home that
// signing, did and stableID are.
func prepareLocalEncryptionKey(ctx context.Context, home standinghome.Home, signing ed25519.PrivateKey, did, stableID string, rotate bool) (string, *awid.EncryptionKeyAssertion, error) {
	bound := standinghome.Bound{DIDKey: did}
	if trimmed := strings.TrimSpace(stableID); strings.HasPrefix(trimmed, "did:aw:") {
		bound.DIDAW = trimmed
	}
	status := "published"
	var assertion *awid.EncryptionKeyAssertion
	err := withHomeLock(home, func() error {
		state, err := awconfig.LoadEncryptionKeyStateFrom(filepath.Join(home.Root, standinghome.KeyringFile))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		hasActive := state != nil && state.ActiveRecord() != nil
		if rotate && !hasActive {
			return errors.New("no active E2E encryption key found; run `aweb id encryption-key setup` first")
		}
		if rotate || !hasActive {
			status = "created"
			if rotate {
				status = "rotated"
			}
			assertion, err = standinghome.AddEncryptionKey(ctx, home.Root, signing, bound, time.Now)
			return err
		}
		active, err := standinghome.LoadActiveEncryptionKey(home.Root)
		if err != nil {
			return err
		}
		if err := awid.VerifyEncryptionKeyAssertion(active.Assertion, did, stableID, time.Now().UTC()); err != nil {
			if !shouldRefreshEncryptionKeyForIdentityBinding(err) {
				return fmt.Errorf("local E2E encryption-key assertion is stale or mismatched: %w", err)
			}
			status = "rebound"
			assertion, err = standinghome.RebindEncryptionKey(home.Root, signing, bound, time.Now())
			return err
		}
		assertion = active.Assertion
		return nil
	})
	return status, assertion, err
}

// prepareRegistryEncryptionKey is prepareEncryptionKey, in its
// publish-if-needed mode, for an identity that has a registry and no aweb
// service: a machine's (docs/identity.md). An assertion nearing its end is
// renewed, a home with no key is given one, and the active assertion is
// published at registryURL unless the home records it published there. A
// publication that fails leaves the key and its assertion in the home, for
// the next call to publish.
func prepareRegistryEncryptionKey(ctx context.Context, home standinghome.Home, signing ed25519.PrivateKey, did, stableID string, registry *awid.RegistryClient, registryURL string) (*awid.EncryptionKeyAssertion, error) {
	publish := func(assertion *awid.EncryptionKeyAssertion) error {
		if err := registry.PublishEncryptionKey(ctx, registryURL, stableID, assertion); err != nil {
			return fmt.Errorf("publish encryption key to awid: %w", err)
		}
		return nil
	}
	if _, err := renewEncryptionKeyOf(home, signing, did, stableID, false, publish); err != nil && !shouldRefreshEncryptionKeyForIdentityBinding(err) {
		return nil, err
	}
	_, assertion, err := prepareLocalEncryptionKey(ctx, home, signing, did, stableID, false)
	if err != nil {
		return nil, err
	}
	if encryptionKeyPublished(home.Root, assertion) {
		return assertion, nil
	}
	if err := publish(assertion); err != nil {
		return assertion, err
	}
	return assertion, withHomeLock(home, func() error {
		return standinghome.RecordEncryptionKeyPublished(home.Root, assertion, time.Now())
	})
}

// encryptionKeyPublished reports whether root records assertion, its active
// key's, as published.
func encryptionKeyPublished(root string, assertion *awid.EncryptionKeyAssertion) bool {
	state, err := awconfig.LoadEncryptionKeyStateFrom(filepath.Join(root, standinghome.KeyringFile))
	if err != nil {
		return false
	}
	active := state.ActiveRecord()
	return active != nil && active.KeyID == assertion.EncryptionKeyID && active.PublishedAt != ""
}

// encryptionKeyBackupWarning is aw's (cli/go/cmd/aw/id_encryption_key.go:
// 967-969), naming this home's key directory.
func encryptionKeyBackupWarning(home standinghome.Home) string {
	return "Back up " + filepath.Join(home.Root, standinghome.EncryptionKeysDir) + " with this identity home. Losing archived E2E encryption keys makes old encrypted messages unrecoverable; AC/aweb cannot recover them."
}

// publishEncryptionKey is aw's publishIdentityEncryptionKey
// (cli/go/cmd/aw/id_encryption_key.go): an identity with a stable ID
// publishes at its registry, here the identity's pinned registry, unless, when
// ifNeeded, the registry already has this exact key current; and the key is
// always published to the home's service.
func (c *messaging) publishEncryptionKey(ctx context.Context, assertion *awid.EncryptionKeyAssertion, ifNeeded bool) ([]string, []string, bool, error) {
	var published, skipped []string
	registryCurrent := false
	if stableID := strings.TrimSpace(c.StableID()); stableID == "" {
		skipped = append(skipped, "awid: local identity has no did:aw")
	} else {
		registry, err := c.identityRegistry()
		if err != nil {
			return nil, nil, false, err
		}
		if ifNeeded && c.registryHasCurrentEncryptionKey(ctx, registry, stableID, assertion.EncryptionKeyID) {
			registryCurrent = true
		} else if err := c.publishEncryptionKeyAtRegistry(ctx, registry, stableID, assertion); err != nil {
			return nil, nil, false, err
		} else {
			published = append(published, "awid:"+c.Service.IdentityRegistry)
		}
	}
	if err := c.publishEncryptionKeyAtService(ctx, assertion); err != nil {
		return nil, nil, false, err
	}
	return append(published, "aweb-service"), skipped, registryCurrent, nil
}

// identityRegistry is the registry of the identity this client acts as,
// where its encryption key is published and read.
func (c *messaging) identityRegistry() (*awid.RegistryClient, error) {
	registry := awid.NewAWIDRegistryClient(nil, nil)
	if err := registry.Resolver.TrustRegistryOrigin(c.Service.IdentityRegistry); err != nil {
		return nil, err
	}
	return registry, nil
}

// The two places an encryption key is published at: the identity's registry,
// for stableID, and the home's service. An agent's key and a person's go the
// same way.
func (c *messaging) publishEncryptionKeyAtRegistry(ctx context.Context, registry *awid.RegistryClient, stableID string, assertion *awid.EncryptionKeyAssertion) error {
	if err := registry.PublishEncryptionKey(ctx, c.Service.IdentityRegistry, stableID, assertion); err != nil {
		return fmt.Errorf("publish encryption key to awid: %w", err)
	}
	return nil
}

func (c *messaging) publishEncryptionKeyAtService(ctx context.Context, assertion *awid.EncryptionKeyAssertion) error {
	if _, err := c.Client.Client.PublishMyEncryptionKey(ctx, assertion); err != nil {
		return fmt.Errorf("publish encryption key to aweb service: %w", err)
	}
	return nil
}

// renewEncryptionKey is aw's renewIdentityEncryptionAssertionWithBackoff
// (cli/go/cmd/aw/encryption_renewal.go:26-125): an active assertion expiring
// within the renewal window is re-signed for a new window, published, and
// then saved. Unless force, a renewal attempted within the backoff is not
// retried, and a home another writer holds is left for the next command. As
// in prepareToEncrypt, the home lock is not held across the publication.
func (c *messaging) renewEncryptionKey(ctx context.Context, force bool) error {
	renewed, err := renewEncryptionKeyOf(c.Home, c.SigningKey(), c.DID(), c.StableID(), force, func(assertion *awid.EncryptionKeyAssertion) error {
		published, _, _, err := c.publishEncryptionKey(ctx, assertion, false)
		if err == nil && len(published) == 0 {
			return errors.New("no public discovery target available")
		}
		return err
	})
	if err != nil || !renewed || c.Keys == nil {
		return err
	}
	key, err := standinghome.LoadActiveEncryptionKey(c.Home.Root)
	if err != nil {
		return err
	}
	configureE2EEForRead(c.Client, c.Home, true, &key)
	c.Keys = &key
	return nil
}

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

// maybeRenewEncryptionKey is aw's best-effort renewal before a command that
// uses the network (cli/go/cmd/aw/encryption_renewal.go:127-139,
// root_preparation.go:132): it takes at most five seconds, and a failure is a
// warning, never the command's failure.
func (c *messaging) maybeRenewEncryptionKey(ctx context.Context, warnings io.Writer) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := c.renewEncryptionKey(ctx, false); err != nil {
		fmt.Fprintf(warnings, "Warning: E2E encryption-key assertion renewal failed: %v; automatic renewal will retry in one hour.\n", err)
	}
}

// registryHasCurrentEncryptionKey is aw's (cli/go/cmd/aw/id_encryption_key.go:
// 893-901) at the identity's pinned registry.
func (c *messaging) registryHasCurrentEncryptionKey(ctx context.Context, registry *awid.RegistryClient, stableID, activeKeyID string) bool {
	resolved, err := registry.ResolveKeyAtOnce(ctx, c.Service.IdentityRegistry, stableID)
	if err != nil || resolved.DIDAW != stableID || resolved.CurrentDIDKey != c.DID() {
		return false
	}
	return validatePublishedEncryptionKey(resolved.EncryptionKey, c.DID(), stableID, activeKeyID) == nil
}

// shouldRefreshEncryptionKeyForIdentityBinding is aw's
// (cli/go/cmd/aw/id_encryption_key.go:462-469): an assertion for another
// identity binding is re-signed, not refused.
func shouldRefreshEncryptionKeyForIdentityBinding(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "identity_stable_id") ||
		strings.Contains(msg, "identity_did does not match current did:key")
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
