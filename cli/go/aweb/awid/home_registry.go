package awid

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

// A reader takes the key of a permanent ID from one registry only, the ID's
// home for this reader: the registry of the one state that the reader has saved
// for it. No other registry's word about that key is weighed, and none ever adds
// a state (docs/trust-model.md, "One ID, one home registry"). The registry of an
// address's domain says only which ID the address belongs to.

var (
	errSeveralHomes = errors.New("this reader has saved states of the identity at more than one registry")
	errNotTheHome   = errors.New("another registry is the home of the identity for this reader")
	errKeyUnknown   = errors.New("the registry's history does not contain the key that this reader has confirmed for the identity")
	errDatedAhead   = errors.New("an entry of the identity's history is dated after now")
	errHomeUnread   = errors.New("the registry that says which key the identity has could not be read")
)

// homeState is the home of stableID and the state saved there, or "" when it has
// none. The caller holds the pin store lock.
func (c *Client) homeState(stableID string) (string, *VerifiedLogHead, error) {
	heads, err := c.identityCheckpoints()
	if err != nil {
		return "", nil, err
	}
	home, state := "", (*VerifiedLogHead)(nil)
	for registry, identities := range heads {
		head, ok := identities[stableID]
		if !ok {
			continue
		}
		if home != "" {
			return "", nil, errSeveralHomes
		}
		if head == nil || head.Seq < 1 || head.CurrentDIDKey == "" {
			return "", nil, fmt.Errorf("invalid identity checkpoint")
		}
		home, state = registry, head
	}
	return home, state, nil
}

// knownIdentity is what this reader has of an identity: its home and the state there, or
// without a home the key of a pin that a registry has confirmed.
type knownIdentity struct {
	home      string
	state     *VerifiedLogHead
	confirmed string
	// address is the one that the pin holds.
	address string
}

func (c *Client) knownIdentity(stableID string) (known knownIdentity, err error) {
	if c.pinStore == nil {
		return known, nil
	}
	c.pinStore.mu.Lock()
	defer c.pinStore.mu.Unlock()
	if c.pinStore.undurable.Load() {
		// Something in memory is not on disk: it is written first, or it decides
		// nothing.
		if err := c.savePinStore(); err != nil {
			return known, fmt.Errorf("trust store is not durable: %w", err)
		}
		c.pinStore.undurable.Store(false)
	}
	return c.knownIdentityLocked(stableID)
}

func (c *Client) knownIdentityLocked(stableID string) (known knownIdentity, err error) {
	if known.home, known.state, err = c.homeState(stableID); err != nil || known.home != "" {
		return known, err
	}
	if pin := c.pinStore.Pins[stableID]; pin != nil && (pin.ConfirmedBy == "registry" || pin.LogSeq > 0) {
		known.confirmed, known.address = strings.TrimSpace(pin.DIDKey), pin.Address
	}
	return known, nil
}

// senderKeyAnswer is what the home, or the registry that may become it, says of
// the key that signed a message.
type senderKeyAnswer struct {
	status VerificationStatus
	// present: it is the current key, and a pin may be written for it.
	present bool
	// state is what the registry answered, to be saved: the home's whatever
	// becomes of the message, another's only with a message that is verified
	// (saves).
	state *identityCheckpointWrite
	home  bool
	// silent: the home could not be read, and the key is that of its saved state.
	silent bool
}

// saves says whether the answer's state is saved for a message that came out as
// status.
func (a senderKeyAnswer) saves(status VerificationStatus) bool {
	return a.state != nil && (a.home || a.present && status.Trusted())
}

// senderKey decides the key that signed a message of stableID. asked is the
// registry that is asked while the identity has no home, and address the sender's,
// or "". fresh passes the key cache.
func (c *Client) senderKey(ctx context.Context, registry *RegistryResolver, known knownIdentity, asked, stableID, address, signedBy, receivedAt string, fresh bool) senderKeyAnswer {
	at, seed, anchored := known.home, known.state, false
	if at == "" {
		at = asked
		seed, anchored = c.pinAnchor(stableID)
	}
	if c.pinStore.identityForkedAt(at, stableID) {
		return senderKeyAnswer{status: IdentityMismatch}
	}
	registry.SeedVerifiedHeadAt(at, stableID, seed)
	result := registry.verifyStableIdentityAtRegistry(ctx, at, stableID, signedBy, fresh)
	switch {
	case result.Outcome == StableIdentityHardError:
		return senderKeyAnswer{status: IdentityMismatch}
	case result.Outcome != StableIdentityVerified && silent(result) && known.home != "" && signedBy == known.state.CurrentDIDKey:
		return senderKeyAnswer{status: Verified, silent: true}
	case result.Outcome != StableIdentityVerified || result.VerifiedHead == nil:
		return senderKeyAnswer{status: VerificationStale}
	}
	current := strings.TrimSpace(result.CurrentDIDKey)
	state := &identityCheckpointWrite{RegistryURL: at, StableID: stableID, Head: result.VerifiedHead, CarriesPinAnchor: anchored}
	answer := senderKeyAnswer{status: Verified, present: signedBy == current, state: state, home: known.home != ""}
	if known.confirmed != "" {
		// A pin without a state: no log ever proved its key, so it decides nothing
		// and shuts nobody out. Only the registry of its own address can become the
		// home, by a message from there under the current key, and its history must
		// contain the pin's key.
		if address != known.address {
			return senderKeyAnswer{status: VerificationStale}
		}
		if !answer.present || known.confirmed != current {
			var err error
			if state.History, err = registry.keyHistory(ctx, at, stableID, current); err != nil || !slices.Contains(state.History, known.confirmed) {
				return senderKeyAnswer{status: VerificationStale}
			}
			if !slices.Contains(state.History, signedBy) {
				return senderKeyAnswer{status: IdentityMismatch} // Never the ID's.
			}
		}
		if !answer.present {
			return senderKeyAnswer{status: VerificationStale}
		}
	}
	if !answer.present {
		answer.status = registry.retiredKeyStatus(ctx, at, stableID, current, signedBy, receivedAt)
	}
	return answer
}

// datedAhead says whether a log entry is dated later than the registry's accepted
// skew after now. An honest registry takes no such entry, and a history with one
// could keep a replaced key as held for as long as it likes. Such a history is
// not accepted, and says nothing: this reader's own clock may be behind.
func datedAhead(timestamp string, now time.Time) bool {
	at, err := time.Parse(time.RFC3339, strings.TrimSpace(timestamp))
	return err == nil && at.After(now.Add(didLogTimestampSkew))
}

// silent says whether a registry could not be read, and did not answer that it
// has no such identity.
func silent(result *StableIdentityVerification) bool {
	return result.Outcome == StableIdentityStaleCache || result.ReadError != nil && RegistryUnavailable(result.ReadError)
}

// keyHistory is every key of the identity's whole verified log at a registry.
func (r *RegistryResolver) keyHistory(ctx context.Context, registryURL, stableID, current string) ([]string, error) {
	entries, result := r.verifiedDIDLog(ctx, registryURL, stableID, current)
	if result.Outcome != StableIdentityVerified {
		return nil, errHomeUnread
	}
	keys := make([]string, 0, len(entries))
	for _, entry := range entries {
		keys = append(keys, strings.TrimSpace(entry.NewDIDKey))
	}
	return keys, nil
}

// mayWrite judges once more, by what is known as a state is written, that it is
// the home's, or that its registry may become the home. The caller holds the pin
// store lock.
func (c *Client) mayWrite(write identityCheckpointWrite) error {
	known, err := c.knownIdentityLocked(write.StableID)
	switch {
	case err != nil:
		return err
	case known.home != "" && known.home != write.RegistryURL:
		return errNotTheHome
	case known.confirmed != "" && known.confirmed != write.Head.CurrentDIDKey && !slices.Contains(write.History, known.confirmed):
		return errKeyUnknown
	}
	return nil
}

// resolvedViaExternalRegistry marks an identity whose address and whole log were
// read and verified at the registry of its own domain (fetchEvidenceWithOrigin).
const resolvedViaExternalRegistry = "external-registry"

// RecipientKeyUnknownError refuses a send to an identity whose registry does not
// know the key that this client has confirmed for it, or whose home says another
// key than the registry of its address. Nothing was sent.
type RecipientKeyUnknownError struct {
	Domain string
	// AddressRegistry and Home are the two registries that say different keys.
	AddressRegistry, Home string
}

// ErrorCodeRecipientIdentityMismatch is its code.
const ErrorCodeRecipientIdentityMismatch = "recipient_identity_mismatch"

func (e *RecipientKeyUnknownError) Error() string {
	if e.Home != "" {
		return fmt.Sprintf("%s and %s say different keys for this identity. Its owner has to change the key at the other one too. Nothing was sent.", e.AddressRegistry, e.Home)
	}
	return fmt.Sprintf("The registry of %s does not know this identity's present key. Nothing was sent.", e.Domain)
}

// checkRecipient judges the key that the registry of an address answered for an
// identity, before a message is encrypted to it or bound to it: the identity's
// home must say the same key. A message that is not sent can be sent later. It
// makes no home.
func (c *Client) checkRecipient(ctx context.Context, target string, identity *ResolvedIdentity) error {
	stableID, registry := strings.TrimSpace(identity.StableID), c.addressRegistry()
	if registry == nil || strings.TrimSpace(identity.RegistryURL) == "" || !hasPermanentID(stableID) {
		return nil // A teammate, whose key the service's member row gives.
	}
	unknown := &RecipientKeyUnknownError{Domain: target}
	if domain, _, ok := splitRegistryAddress(target); ok {
		unknown.Domain = domain
	}
	known, err := c.knownIdentity(stableID)
	if err != nil {
		return errors.Join(errHomeUnread, err)
	}
	current := strings.TrimSpace(identity.DID)
	at, seed := known.home, known.state
	if at == "" {
		if known.confirmed == "" && identity.ResolvedVia == resolvedViaExternalRegistry {
			return nil // Its history was verified as it was read.
		}
		at = identity.RegistryURL
		seed, _ = c.pinAnchor(stableID)
	}
	registry.SeedVerifiedHeadAt(at, stableID, seed)
	result := registry.verifyStableIdentityAtRegistry(ctx, at, stableID, "", false)
	switch {
	case result.Outcome == StableIdentityHardError:
		return unknown
	case result.Outcome != StableIdentityVerified || result.VerifiedHead == nil:
		return errHomeUnread
	case strings.TrimSpace(result.CurrentDIDKey) != current && known.home != "":
		unknown.AddressRegistry, unknown.Home = identity.RegistryURL, known.home
	case strings.TrimSpace(result.CurrentDIDKey) != current:
		return errHomeUnread // It says two keys at once.
	}
	if known.home != "" {
		// What the home answers is saved, and nothing else by a send.
		if err := c.saveIdentityCheckpoint(identityCheckpointWrite{RegistryURL: at, StableID: stableID, Head: result.VerifiedHead}); err != nil {
			return errors.Join(errHomeUnread, err)
		}
		if unknown.Home != "" {
			return unknown
		}
		return nil
	}
	if known.confirmed != "" {
		if target != known.address {
			return errHomeUnread
		}
		if history, err := registry.keyHistory(ctx, at, stableID, current); err != nil || !slices.Contains(history, known.confirmed) {
			return errHomeUnread
		}
	}
	return nil
}

// askAddress asks the registry of an address's domain which ID the address
// belongs to: the registry, when it is stableID. Else the outcome says why, and
// a cached answer that disagrees is read once more first.
func (r *RegistryResolver) askAddress(ctx context.Context, address, stableID string) (string, *StableIdentityVerification) {
	domain, name, ok := splitRegistryAddress(address)
	if !ok || strings.TrimSpace(stableID) == "" {
		return "", &StableIdentityVerification{Outcome: StableIdentityDegraded}
	}
	addr, err := r.resolveAddress(ctx, domain, name)
	if err != nil {
		return "", &StableIdentityVerification{Outcome: StableIdentityDegraded, Error: err.Error(), ReadError: err}
	}
	if addr.response.DIDAW != stableID {
		readKey := "address:" + domain + "/" + name
		allowed, lastFailed := r.claimForcedRead(readKey)
		if !allowed && lastFailed {
			return "", &StableIdentityVerification{Outcome: StableIdentityStaleCache, Error: "registry address could not be read again in this interval"}
		}
		if allowed {
			addr, err = r.resolveAddressFresh(ctx, domain, name, true)
			r.recordForcedRead(readKey, err != nil)
			if err != nil {
				return "", &StableIdentityVerification{Outcome: StableIdentityStaleCache, Error: err.Error(), ReadError: err}
			}
		}
		if addr.response.DIDAW != stableID {
			return "", &StableIdentityVerification{Outcome: StableIdentityHardError, Error: "registry address did:aw mismatch"}
		}
	}
	return addr.authority.RegistryURL, nil
}

func isNotFound(err error) bool {
	code, ok := HTTPStatusCode(err)
	return ok && code == http.StatusNotFound
}
