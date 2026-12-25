package awid

import (
	"context"
	"strings"
	"time"
)

// didLogTimestampSkew is how far a log entry's own timestamp may differ from
// the registry's clock when the registry accepts it.
const didLogTimestampSkew = 300 * time.Second

// retiredKeyHeldAt reports whether key was the identity's when this reader's
// service received a mail row, by the entries of the identity's verified
// registry log (docs/trust-model.md, "Mail signed by a retired key"). The
// key must have entered the log
// and been retired by its owner's own rotation, and receivedAt, the row's own
// created_at, must fall inside that interval: from the entering entry's
// timestamp less the registry's accepted skew, to before the retiring
// entry's timestamp. A key retired by any other act is never vouched for, and
// nothing the signer wrote is read.
func retiredKeyHeldAt(entries []DidKeyEvidence, key, receivedAt string) bool {
	key = strings.TrimSpace(key)
	at, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(receivedAt))
	if err != nil || key == "" {
		return false
	}
	for i := 0; i+1 < len(entries); i++ {
		in, out := entries[i], entries[i+1]
		if strings.TrimSpace(in.NewDIDKey) != key || out.Operation != "rotate_key" ||
			out.PreviousDIDKey == nil || strings.TrimSpace(*out.PreviousDIDKey) != key ||
			strings.TrimSpace(out.AuthorizedBy) != key {
			continue
		}
		entered, err := time.Parse(time.RFC3339, in.Timestamp)
		if err != nil {
			continue
		}
		retired, err := time.Parse(time.RFC3339, out.Timestamp)
		if err != nil {
			continue
		}
		if !at.Before(entered.Add(-didLogTimestampSkew)) && at.Before(retired) {
			return true
		}
	}
	return false
}

// retiredKeyStatus decides a mail row signed by key when the registry's
// verified current key for stableID is another: Verified when the registry's
// full log, verified again from genesis against the checkpoint, shows key was
// the identity's when the row was received. A log that cannot be read leaves
// the row VerificationStale; every other case is an IdentityMismatch,
// including a row with no receipt time (chat, or the released Go API).
func (r *RegistryResolver) retiredKeyStatus(ctx context.Context, registryURL, stableID, currentDIDKey, key, receivedAt string) VerificationStatus {
	if strings.TrimSpace(receivedAt) == "" {
		return IdentityMismatch
	}
	entries, result := r.verifiedDIDLog(ctx, registryURL, stableID, currentDIDKey)
	switch result.Outcome {
	case StableIdentityVerified:
		if retiredKeyHeldAt(entries, key, receivedAt) {
			return Verified
		}
		return IdentityMismatch
	case StableIdentityHardError:
		return IdentityMismatch
	default:
		return VerificationStale
	}
}

// addressRegistry is the registry resolver that verifies addressed senders,
// when this client has one.
func (c *Client) addressRegistry() *RegistryResolver {
	switch resolver := c.resolver.(type) {
	case *RegistryResolver:
		return resolver
	case *ChainResolver:
		return resolver.Registry
	}
	return nil
}

// unwrittenSenderStatus is the pin decision for mail whose key the identity's
// home vouches for and that changes nothing: under a key that its owner has since
// replaced, or while the home cannot be read. The address must be the sender's:
// by its registry (addressIs), or by the pin, which holds the address for this
// identity; one that holds it for another is a mismatch. The store is only read.
func (c *Client) unwrittenSenderStatus(status VerificationStatus, trustAddress, fromStableID string, addressIs bool, meta *agentMeta, unconfirmed func() VerificationStatus) VerificationStatus {
	pinned, held := "", false
	if c.pinStore != nil {
		c.pinStore.mu.Lock()
		pinned, held = c.pinStore.Addresses[trustAddress]
		if pin := c.pinStore.Pins[pinned]; pin != nil && pin.StableID == fromStableID {
			pinned = fromStableID // An entry under the key that names the ID.
		}
		c.pinStore.mu.Unlock()
	}
	switch {
	case held && pinned != fromStableID:
		return IdentityMismatch
	case !addressIs && meta.registrySaysNoSuchAddress():
		return unconfirmed()
	case !addressIs && !held:
		return VerificationStale
	case meta.Custody == CustodyCustodial && status == Verified:
		return VerifiedCustodial
	}
	return status
}
