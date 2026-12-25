package awid

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// A registry answers for an identity with its own log, which may hold only the
// start of the identity's history: a key that the owner has replaced is still
// the current one there. So the history that the asked registry gives must
// contain every key that this reader has accepted for the identity at another
// registry (docs/trust-model.md, "TOFU pins and durable continuity").

// acceptedStates are the checkpoints that this reader has for stableID, by
// registry. A state that cannot be read is an error. The caller holds the pin
// store lock.
func (c *Client) acceptedStates(stableID string) (map[string]*VerifiedLogHead, error) {
	heads, err := c.identityCheckpoints()
	if err != nil {
		return nil, err
	}
	states := map[string]*VerifiedLogHead{}
	for registry, identities := range heads {
		head, ok := identities[stableID]
		if !ok {
			continue
		}
		if head == nil || head.Seq < 1 || head.CurrentDIDKey == "" {
			return nil, fmt.Errorf("invalid identity checkpoint")
		}
		states[registry] = head
	}
	return states, nil
}

// keysKnownElsewhere are the keys that the answer of registryURL must account
// for, and the registries they were accepted at. There is none when registryURL
// is the reader's team's and has a state: it decides alone, so that nobody locks
// an owner out. The caller holds the pin store lock.
func (c *Client) keysKnownElsewhere(registryURL, teamURL, stableID string) (map[string]string, error) {
	states, err := c.acceptedStates(stableID)
	if err != nil {
		return nil, err
	}
	known := map[string]string{}
	if states[registryURL] != nil && SameRegistryOrigin(registryURL, teamURL) {
		return known, nil
	}
	for registry, head := range states {
		if registry != registryURL {
			known[head.CurrentDIDKey] = registry
		}
	}
	if pin := c.pinStore.Pins[stableID]; pin != nil && pin.DIDKey != "" && states[registryURL] == nil && len(known) > 0 && known[pin.DIDKey] == "" {
		// The pin's key was accepted too, at one of these registries.
		known[pin.DIDKey] = ""
	}
	return known, nil
}

// unaccounted is the first of the known keys that neither is current nor is in
// history, and whether there is one.
func unaccounted(known map[string]string, current string, history []string) (string, bool) {
	keys := make([]string, 0, len(known))
	for key := range known {
		if key != current && !slices.Contains(history, key) {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return "", false
	}
	slices.Sort(keys)
	return keys[0], true
}

// knownKeyAnswer is what the keys known elsewhere say of a registry's answer.
type knownKeyAnswer struct {
	// status is Verified when they are accounted for.
	status VerificationStatus
	// refused: they are not. Nothing of the answer is saved, whatever status
	// says of the message: an old one may still be Verified, by the history of a
	// registry where its key was replaced.
	refused bool
	// history is the keys of the whole log, when it had to be read.
	history []string
}

// judgeKnownKeys judges the verified answer of registryURL, for every sender: of
// an address that is known, of a new one, and without one. The whole log is read
// only when another registry has a key that is not the current one here.
func (c *Client) judgeKnownKeys(ctx context.Context, registry *RegistryResolver, registryURL, teamURL, stableID, current, signedBy, receivedAt string) knownKeyAnswer {
	unread := knownKeyAnswer{status: VerificationStale, refused: true}
	if c.pinStore == nil {
		return knownKeyAnswer{status: Verified}
	}
	c.pinStore.mu.Lock()
	known, err := c.keysKnownElsewhere(registryURL, teamURL, stableID)
	c.pinStore.mu.Unlock()
	if err != nil {
		return unread
	}
	missing, isMissing := unaccounted(known, current, nil)
	if !isMissing {
		return knownKeyAnswer{status: Verified}
	}
	if registry == nil {
		return unread
	}
	entries, result := registry.verifiedDIDLog(ctx, registryURL, stableID, current)
	switch result.Outcome {
	case StableIdentityVerified:
	case StableIdentityHardError:
		return knownKeyAnswer{status: IdentityMismatch, refused: true}
	default:
		return unread
	}
	history := make([]string, 0, len(entries))
	for _, entry := range entries {
		history = append(history, strings.TrimSpace(entry.NewDIDKey))
	}
	if missing, isMissing = unaccounted(known, current, history); !isMissing {
		return knownKeyAnswer{status: Verified, history: history}
	}
	status := IdentityMismatch
	if at := known[missing]; at != "" && missing != signedBy {
		// An old message, from before the owner replaced its key: the registry
		// that has the change says when.
		status = registry.scopedReceivedRegistry(at).retiredKeyStatus(ctx, at, stableID, missing, signedBy, receivedAt)
	}
	return knownKeyAnswer{status: status, refused: true}
}

var errKnownKeysChanged = errors.New("what this reader knows of the identity changed while it was checked")

// readerTeamRegistry is the registry of the team that this client reads for, or
// "" when it has none or it cannot be told.
func (c *Client) readerTeamRegistry(ctx context.Context) string {
	chain, ok := c.resolver.(*ChainResolver)
	if !ok || chain.DeliveryTeamRegistry == nil || chain.Team == nil {
		return ""
	}
	url, _, err := chain.DeliveryTeamRegistry.receivedRegistry(ctx, chain.Team.TeamID)
	if err != nil {
		return ""
	}
	return url
}
