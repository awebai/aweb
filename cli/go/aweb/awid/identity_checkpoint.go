package awid

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
)

// receivedHeadsField holds every identity's anti-rollback checkpoints, keyed
// by registry and then stable ID, in the pin store's forward-compatible root
// metadata: one checkpoint per (registry, stable ID), shared with channel-core.
// A pin keeps only its key binding (docs/trust-model.md). Older clients
// preserve the field without inventing an address for an identity.
const receivedHeadsField = "received_identity_heads"

// forkedIdentitiesField holds the identities of which one reader's stores had
// two different log entries at one sequence (JoinPinStores), by registry, with
// the lowest such sequence. Nothing removes a mark.
const forkedIdentitiesField = "forked_identities"

// IdentityForked says whether a registry told this reader two histories of
// stableID. In a store whose marks do not read, every identity is: such a
// store is refused where it is read (ParsePinStore), and trusts nobody.
func (ps *PinStore) IdentityForked(stableID string) bool {
	forks, err := ps.forkedIdentities()
	for _, ids := range forks {
		if _, forked := ids[strings.TrimSpace(stableID)]; forked {
			return true
		}
	}
	return err != nil
}

// identityForkedAt is IdentityForked for the registry at registryURL. Neither
// history is trusted, nor a longer one that this registry tells later: what
// the identity signed is not verified while this registry answers for it. Each
// check of a sender against a registry asks it, for a sender with an address
// (checkStableIdentityRegistry) and for one without (normalizeReceivedSender).
func (ps *PinStore) identityForkedAt(registryURL, stableID string) bool {
	forks, err := ps.forkedIdentities()
	_, forked := forks[registryURL][strings.TrimSpace(stableID)]
	return forked || err != nil
}

func (ps *PinStore) forkedIdentities() (map[string]map[string]int, error) {
	if ps == nil {
		return nil, nil
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	marks, held := ps.unknown[forkedIdentitiesField]
	if !held {
		return nil, nil
	}
	return decodeForkedIdentities(marks)
}

// decodeForkedIdentities reads a store's marks. Marks that do not read are an
// error, and never no marks.
func decodeForkedIdentities(raw any) (map[string]map[string]int, error) {
	forks := map[string]map[string]int{}
	data, err := json.Marshal(raw)
	if err == nil {
		err = json.Unmarshal(data, &forks)
	}
	if err != nil || len(forks) == 0 {
		return nil, fmt.Errorf("invalid marks of forked identities")
	}
	for _, ids := range forks {
		if len(ids) == 0 {
			return nil, fmt.Errorf("invalid marks of forked identities")
		}
		for _, seq := range ids {
			if seq < 1 {
				return nil, fmt.Errorf("invalid marks of forked identities")
			}
		}
	}
	return forks, nil
}

func markFork(forks map[string]map[string]int, registry, id string, seq int) {
	if forks[registry] == nil {
		forks[registry] = map[string]int{}
	}
	if marked, ok := forks[registry][id]; !ok || seq < marked {
		forks[registry][id] = seq
	}
}

// identityCheckpointWrite records one verified head.
type identityCheckpointWrite struct {
	RegistryURL string
	StableID    string
	Head        *VerifiedLogHead
	// CarriesPinAnchor: the head was verified from the anchor kept on the pin,
	// which this checkpoint now holds; the pin's copy is cleared.
	CarriesPinAnchor bool
	// Elsewhere, when set, are the checkpoints at other registries that this one
	// was decided by. It is not written when they have changed since.
	Elsewhere map[string]VerifiedLogHead
}

// identityCheckpoints decodes the checkpoint map; the caller holds the pin
// store lock.
func (c *Client) identityCheckpoints() (map[string]map[string]*VerifiedLogHead, error) {
	heads := map[string]map[string]*VerifiedLogHead{}
	raw, ok := c.pinStore.unknown[receivedHeadsField]
	if !ok {
		return heads, nil
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &heads); err != nil {
		return nil, err
	}
	if heads == nil {
		return nil, fmt.Errorf("invalid identity checkpoints")
	}
	return heads, nil
}

// identityCheckpoint is the checkpoint held for stableID at registryURL, or
// nil when there is none.
func (c *Client) identityCheckpoint(registryURL, stableID string) (*VerifiedLogHead, error) {
	if c.pinStore == nil {
		return nil, nil
	}
	c.pinStore.mu.Lock()
	defer c.pinStore.mu.Unlock()
	if c.pinStore.undurable.Load() {
		return nil, fmt.Errorf("trust store is not durable")
	}
	heads, err := c.identityCheckpoints()
	if err != nil {
		return nil, err
	}
	head, ok := heads[registryURL][stableID]
	if !ok {
		return nil, nil
	}
	if head == nil || head.Seq < 1 || len(head.EntryHash) != 64 || !isLowerHex(head.EntryHash) || head.CurrentDIDKey == "" {
		return nil, fmt.Errorf("invalid identity checkpoint")
	}
	if _, err := ExtractPublicKey(head.CurrentDIDKey); err != nil {
		return nil, err
	}
	return head, nil
}

// identityCheckpointOrPinAnchor is the checkpoint for stableID at
// registryURL; without one, the anchor an earlier client kept on the pin,
// offered once as the seed it is carried from (fromPin). An unreadable
// checkpoint seeds nothing: the verification then runs from the full log.
func (c *Client) identityCheckpointOrPinAnchor(registryURL, stableID string) (head *VerifiedLogHead, fromPin bool) {
	if checkpoint, err := c.identityCheckpoint(registryURL, stableID); err != nil || checkpoint != nil {
		return checkpoint, false
	}
	if c.pinStore == nil {
		return nil, false
	}
	c.pinStore.mu.Lock()
	defer c.pinStore.mu.Unlock()
	pin, ok := c.pinStore.Pins[stableID]
	if !ok || pin == nil || pin.LogSeq < 1 || strings.TrimSpace(pin.LogEntryHash) == "" {
		return nil, false
	}
	return &VerifiedLogHead{Seq: pin.LogSeq, EntryHash: pin.LogEntryHash, CurrentDIDKey: pin.DIDKey}, true
}

// identityCheckpointedElsewhere reports a checkpoint for stableID at a
// registry other than registryURL: the identity has moved registries.
func (c *Client) identityCheckpointedElsewhere(registryURL, stableID string) bool {
	elsewhere, _ := c.identityCheckpointsElsewhere(registryURL, stableID)
	return len(elsewhere) > 0
}

// identityCheckpointsElsewhere are the checkpoints for stableID at every
// registry other than registryURL, by registry.
func (c *Client) identityCheckpointsElsewhere(registryURL, stableID string) (map[string]VerifiedLogHead, error) {
	if c.pinStore == nil {
		return nil, nil
	}
	c.pinStore.mu.Lock()
	defer c.pinStore.mu.Unlock()
	return c.checkpointsElsewhereLocked(registryURL, stableID)
}

func (c *Client) checkpointsElsewhereLocked(registryURL, stableID string) (map[string]VerifiedLogHead, error) {
	heads, err := c.identityCheckpoints()
	if err != nil {
		return nil, err
	}
	elsewhere := map[string]VerifiedLogHead{}
	for registry, identities := range heads {
		head, ok := identities[stableID]
		if !ok || registry == registryURL {
			continue
		}
		if head == nil || head.Seq < 1 || head.CurrentDIDKey == "" {
			return nil, fmt.Errorf("invalid identity checkpoint")
		}
		elsewhere[registry] = *head
	}
	return elsewhere, nil
}

// keyMovedWithIdentity says whether an identity that a registry verifies for
// the first time, with key as its current one, keeps there the key that this
// reader knows from other registries, or one that the known key announced. The
// new registry may hold only the start of its log, where a replaced key is
// still the current one.
func (c *Client) keyMovedWithIdentity(elsewhere map[string]VerifiedLogHead, key string, announced *RotationAnnouncement) bool {
	longest := 0
	for _, head := range elsewhere {
		longest = max(longest, head.Seq)
	}
	for _, head := range elsewhere {
		if head.Seq == longest && head.CurrentDIDKey != key && (announced == nil || !c.verifyRotationAnnouncement(announced, key, head.CurrentDIDKey)) {
			return false
		}
	}
	return true
}

// saveIdentityCheckpoint advances the checkpoint for (registry, stable ID) to
// a verified head. Reading, comparing and saving are one critical section, so
// two verifications cannot both pass the comparison and write out of order. A
// lower sequence is a rollback and an equal sequence with another entry a
// fork; both are refused. A failed save marks the store not durable.
func (c *Client) saveIdentityCheckpoint(write identityCheckpointWrite) error {
	if c.pinStore == nil || write.Head == nil || write.Head.Seq < 1 || strings.TrimSpace(write.Head.EntryHash) == "" {
		return nil
	}
	c.pinStore.mu.Lock()
	defer c.pinStore.mu.Unlock()
	heads, err := c.identityCheckpoints()
	if err != nil {
		return err
	}
	if write.Elsewhere != nil {
		if now, err := c.checkpointsElsewhereLocked(write.RegistryURL, write.StableID); err != nil || !reflect.DeepEqual(now, write.Elsewhere) {
			return fmt.Errorf("identity checkpoints at other registries changed")
		}
	}
	if heads[write.RegistryURL] == nil {
		heads[write.RegistryURL] = map[string]*VerifiedLogHead{}
	}
	old := heads[write.RegistryURL][write.StableID]
	if old != nil && old.Seq > write.Head.Seq {
		return fmt.Errorf("identity checkpoint rollback")
	}
	if old != nil && old.Seq == write.Head.Seq && old.EntryHash != write.Head.EntryHash {
		return fmt.Errorf("identity checkpoint fork")
	}
	heads[write.RegistryURL][write.StableID] = write.Head
	if err := c.pinStore.setRootField(receivedHeadsField, heads, len(heads)); err != nil {
		return err
	}
	if write.CarriesPinAnchor {
		if pin, ok := c.pinStore.Pins[write.StableID]; ok && pin != nil {
			pin.LogSeq, pin.LogEntryHash = 0, ""
		}
	}
	if err := c.savePinStore(); err != nil {
		c.pinStore.undurable.Store(true)
		return err
	}
	return nil
}

// setRootField keeps value, which has count entries, in the store's root
// metadata; with none, the field is absent. The caller holds the store's lock.
func (ps *PinStore) setRootField(field string, value any, count int) error {
	if count == 0 {
		delete(ps.unknown, field)
		return nil
	}
	// Plain values are required by the pin store's unknown-field serializer.
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	var plain map[string]any
	if err := json.Unmarshal(data, &plain); err != nil {
		return err
	}
	if ps.unknown == nil {
		ps.unknown = map[string]any{}
	}
	ps.unknown[field] = plain
	return nil
}
