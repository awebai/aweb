package main

// A person's encryption keys (docs/e2e-messaging-contract.md, "Mail with a
// person" and "A person's own encryption keys"). A person who holds their own
// signing key holds no stored encryption key: key number n is derived from
// the signing key (awid.DerivePersonEncryptionKey), so every machine that
// holds the signing key reads the same mail with nothing copied. The counter
// only goes up: a new key, at a grant or a revoke, is the next n.
//
// Reading needs no network: the key a mail is wrapped to is found by its ID
// among the derived ones. Sending reads the person's registry for the key
// that is current, publishes the first one when none is, and gives the
// team's service the same assertion, as an agent's send does
// (prepareEncryptionKey).

import (
	"context"
	"crypto/ecdh"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

const (
	// personKeyCounters is how many counters the search for a key's ID tries.
	personKeyCounters = 1024
	// personKeyRenewal is how long before its expiry a person's assertion is
	// signed again for the same key, as an agent's is
	// (standinghome.PrepareRenewal).
	personKeyRenewal = 14 * 24 * time.Hour
	// personKeyClockBudget is how long a new key waits for the clock to pass
	// the current key's second: the registry's current key is the latest by
	// its creation time (standinghome's rotationClockBudget).
	personKeyClockBudget = 3 * time.Second
)

// personKeys are the encryption keys derived in one command, by counter.
type personKeys struct {
	// stableID and did are the person's did:aw and current did:key.
	stableID, did string
	derive        func(counter uint32) (*ecdh.PrivateKey, error)
	mu            sync.Mutex
	keys          []*ecdh.PrivateKey
	ids           []string
	// ready says that the client holds the person's current key, published:
	// one command prepares it once.
	ready bool
}

// at is the key of counter and its ID. The caller holds mu.
func (k *personKeys) at(counter uint32) (*ecdh.PrivateKey, string, error) {
	for uint32(len(k.keys)) <= counter {
		key, err := k.derive(uint32(len(k.keys)))
		if err != nil {
			return nil, "", err
		}
		id, err := awid.ComputeEncryptionKeyID(key.PublicKey().Bytes())
		if err != nil {
			return nil, "", err
		}
		k.keys, k.ids = append(k.keys, key), append(k.ids, id)
	}
	return k.keys[counter], k.ids[counter], nil
}

// errNotAPersonKey is a key ID that no counter of this signing key gives.
var errNotAPersonKey = errors.New("this encryption key is not one of the keys of the person's signing key")

// byID is the key with keyID and its counter.
func (k *personKeys) byID(keyID string) (*ecdh.PrivateKey, uint32, error) {
	keyID = strings.TrimSpace(keyID)
	k.mu.Lock()
	defer k.mu.Unlock()
	for counter := uint32(0); counter < personKeyCounters; counter++ {
		key, id, err := k.at(counter)
		if err != nil {
			return nil, 0, err
		}
		if id == keyID {
			return key, counter, nil
		}
	}
	return nil, 0, errNotAPersonKey
}

// readWithPersonKeys lets the client of the person stableID, whose current
// key is did, open mail wrapped to any key of theirs, current or earlier.
func (c *messaging) readWithPersonKeys(stableID, did string) {
	keys := &personKeys{stableID: strings.TrimSpace(stableID), did: strings.TrimSpace(did), derive: c.person.encryptionKey}
	c.personKeys = keys
	c.Client.Client.SetE2EEArchivedKeyLoader(func(keyID string) (*ecdh.PrivateKey, error) {
		key, _, err := keys.byID(keyID)
		return key, err
	})
}

// personRegistry is the person's own registry, where their key is published.
func (c *messaging) personRegistry() (*awid.RegistryClient, error) {
	registry := awid.NewAWIDRegistryClient(nil, nil)
	if err := registry.Resolver.TrustRegistryOrigin(c.Service.IdentityRegistry); err != nil {
		return nil, err
	}
	return registry, nil
}

// publishedPersonKey is the assertion that the person's registry holds as
// current, nil when none is published, with its key and counter. A key that
// this signing key does not give is refused: person_key_unknown.
func (c *messaging) publishedPersonKey(ctx context.Context, registry *awid.RegistryClient) (*awid.EncryptionKeyAssertion, *ecdh.PrivateKey, uint32, error) {
	stableID, did := c.personKeys.stableID, c.personKeys.did
	resolved, err := registry.ResolveKeyAtOnce(ctx, c.Service.IdentityRegistry, stableID)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("read the encryption key published for %s: %w", stableID, err)
	}
	if resolved.DIDAW != stableID || resolved.CurrentDIDKey != did {
		return nil, nil, 0, fmt.Errorf("the registry names another current key for %s than the one this command signs with", stableID)
	}
	published := resolved.EncryptionKey
	if published == nil {
		return nil, nil, 0, nil
	}
	// As of just before its expiry, so that an expired key is renewed.
	at := time.Now().UTC()
	if expiry, err := time.Parse(time.RFC3339Nano, published.ExpiresAt); err == nil && !expiry.After(at) {
		at = expiry.Add(-time.Nanosecond)
	}
	if err := awid.VerifyEncryptionKeyAssertion(published, did, stableID, at); err != nil {
		return nil, nil, 0, fmt.Errorf("the encryption key published for %s does not verify: %w", stableID, err)
	}
	key, counter, err := c.personKeys.byID(published.EncryptionKeyID)
	if errors.Is(err, errNotAPersonKey) {
		return nil, nil, 0, refuse("person_key_unknown", "the encryption key published for %s is not one of this signing key's own: another program published it. Nothing was sent or published", stableID)
	}
	if err != nil {
		return nil, nil, 0, err
	}
	return published, key, counter, nil
}

// signPersonKey signs the assertion of the person's key number counter, with
// custody, naming previous as the key before it.
func (c *messaging) signPersonKey(counter uint32, custody, previous string, now time.Time) (*awid.EncryptionKeyAssertion, *ecdh.PrivateKey, error) {
	c.personKeys.mu.Lock()
	key, _, err := c.personKeys.at(counter)
	c.personKeys.mu.Unlock()
	if err != nil {
		return nil, nil, err
	}
	reads := "only you can read mail encrypted to it"
	if custody == awid.EncryptionKeyCustodyHosted {
		reads = "the service you grant can read mail encrypted to it"
	}
	assertion, err := awid.BuildEncryptionKeyAssertionWith(
		c.person.certificateSigner(fmt.Sprintf("publish your encryption key number %d; %s", counter, reads)),
		c.personKeys.did, c.personKeys.stableID, custody, key.PublicKey().Bytes(), previous, now)
	if err != nil {
		return nil, nil, err
	}
	return assertion, key, nil
}

// publishPersonKey publishes assertion at the person's registry, unless it
// is already there, and at the team's service, and makes it the key that the
// client encrypts its own copy to.
func (c *messaging) publishPersonKey(ctx context.Context, registry *awid.RegistryClient, assertion *awid.EncryptionKeyAssertion, key *ecdh.PrivateKey, atRegistry bool) error {
	if !atRegistry {
		if err := registry.PublishEncryptionKey(ctx, c.Service.IdentityRegistry, c.personKeys.stableID, assertion); err != nil {
			return fmt.Errorf("publish the encryption key at the registry: %w", err)
		}
	}
	if _, err := c.Client.Client.PublishMyEncryptionKey(ctx, assertion); err != nil {
		return fmt.Errorf("publish the encryption key at the team's service: %w", err)
	}
	c.Client.Client.SetE2EEKey(assertion, key)
	c.personKeys.ready = true
	return nil
}

// preparePersonKey makes the person's current key ready for an encrypted
// send: the first key, published with custody self, when none is published;
// the published one otherwise, signed again when it expires soon.
func (c *messaging) preparePersonKey(ctx context.Context) error {
	if c.personKeys.ready {
		return nil
	}
	registry, err := c.personRegistry()
	if err != nil {
		return err
	}
	published, key, counter, err := c.publishedPersonKey(ctx, registry)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if published == nil {
		assertion, key, err := c.signPersonKey(0, awid.EncryptionKeyCustodySelf, "", now)
		if err != nil {
			return err
		}
		return c.publishPersonKey(ctx, registry, assertion, key, false)
	}
	if expiry, err := time.Parse(time.RFC3339Nano, published.ExpiresAt); err == nil && expiry.After(now.Add(personKeyRenewal)) {
		return c.publishPersonKey(ctx, registry, published, key, true)
	}
	previous := ""
	if published.PreviousEncryptionKeyID != nil {
		previous = *published.PreviousEncryptionKeyID
	}
	renewed, key, err := c.signPersonKey(counter, published.Custody, previous, now)
	if err != nil {
		return err
	}
	return c.publishPersonKey(ctx, registry, renewed, key, false)
}

// nextPersonKey makes the person's next key current, with custody: the key
// after the published one, or the first. Its creation time is later than the
// published key's, which the clock is waited for.
func (c *messaging) nextPersonKey(ctx context.Context, registry *awid.RegistryClient, published *awid.EncryptionKeyAssertion, counter uint32, custody string) (*awid.EncryptionKeyAssertion, *ecdh.PrivateKey, error) {
	next, previous, now := uint32(0), "", time.Now().UTC()
	if published != nil {
		if counter+1 >= personKeyCounters {
			return nil, nil, refuse("person_key_counter_spent", "this signing key has given all %d of its encryption keys", personKeyCounters)
		}
		next, previous = counter+1, published.EncryptionKeyID
		created, err := time.Parse(time.RFC3339Nano, published.CreatedAt)
		if err != nil {
			return nil, nil, err
		}
		if wait := created.Add(time.Second).Sub(now); wait > personKeyClockBudget {
			return nil, nil, fmt.Errorf("the published encryption key was created at %s, after this machine's clock; nothing was published", published.CreatedAt)
		} else if wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, nil, ctx.Err()
			case <-timer.C:
			}
			now = time.Now().UTC()
		}
	}
	assertion, key, err := c.signPersonKey(next, custody, previous, now)
	if err != nil {
		return nil, nil, err
	}
	if err := c.publishPersonKey(ctx, registry, assertion, key, false); err != nil {
		return nil, nil, err
	}
	return assertion, key, nil
}

// sharedPersonKey is what sharePersonEncryptionKey made: the person's new
// current key's assertion, and the copy of that key for the service.
type sharedPersonKey struct {
	Assertion *awid.EncryptionKeyAssertion
	Copy      *awid.PersonKeyCopy
}

// sharePersonEncryptionKey is what the person's client does at granting
// (docs/identity.md, "A grant held by a service"): it makes the person's
// next encryption key, publishes its assertion with custody hosted_custodial
// at the person's registry and at the team's service, and seals a copy of
// that one key to serviceKey, the granted service's raw X25519 public key.
// The caller delivers the copy. When it fails before the registry took the
// new key, the earlier key stays current.
func (c *messaging) sharePersonEncryptionKey(ctx context.Context, serviceKey []byte) (sharedPersonKey, error) {
	if c.person == nil {
		return sharedPersonKey{}, errors.New("only a person shares their encryption key with a service")
	}
	if len(serviceKey) != 32 {
		return sharedPersonKey{}, usage("the service's key is %d bytes, not an X25519 key's 32", len(serviceKey))
	}
	registry, err := c.personRegistry()
	if err != nil {
		return sharedPersonKey{}, err
	}
	published, _, counter, err := c.publishedPersonKey(ctx, registry)
	if err != nil {
		return sharedPersonKey{}, err
	}
	assertion, key, err := c.nextPersonKey(ctx, registry, published, counter, awid.EncryptionKeyCustodyHosted)
	if err != nil {
		return sharedPersonKey{}, err
	}
	sealed, err := awid.SealPersonKeyCopy(key, c.personKeys.stableID, c.personKeys.did, serviceKey)
	if err != nil {
		return sharedPersonKey{}, err
	}
	return sharedPersonKey{Assertion: assertion, Copy: sealed}, nil
}

// reclaimPersonEncryptionKey is what the person's client does when a grant
// held by a service ends: it makes the person's next encryption key current
// with custody self, so that new mail is readable only in their own client.
// A person whose current key is already their own alone gets that key's
// assertion, published again at the team's service: calling it again after a
// failure is safe.
func (c *messaging) reclaimPersonEncryptionKey(ctx context.Context) (*awid.EncryptionKeyAssertion, error) {
	if c.person == nil {
		return nil, errors.New("only a person takes their encryption key back from a service")
	}
	registry, err := c.personRegistry()
	if err != nil {
		return nil, err
	}
	published, key, counter, err := c.publishedPersonKey(ctx, registry)
	if err != nil {
		return nil, err
	}
	if published != nil && published.Custody != awid.EncryptionKeyCustodyHosted {
		return published, c.publishPersonKey(ctx, registry, published, key, true)
	}
	assertion, _, err := c.nextPersonKey(ctx, registry, published, counter, awid.EncryptionKeyCustodySelf)
	return assertion, err
}
