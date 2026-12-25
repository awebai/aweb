package awid

import (
	"encoding/json"
	"fmt"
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
	// History is every key of the registry's log, when a pin without a state had
	// to be accounted for (mayWrite).
	History []string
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

// pinAnchor is the anchor that an earlier client kept on the pin of an identity
// without a state: the seed of its first state, which then carries it.
func (c *Client) pinAnchor(stableID string) (head *VerifiedLogHead, ok bool) {
	if c.pinStore == nil {
		return nil, false
	}
	c.pinStore.mu.Lock()
	defer c.pinStore.mu.Unlock()
	pin := c.pinStore.Pins[stableID]
	if pin == nil || pin.LogSeq < 1 || strings.TrimSpace(pin.LogEntryHash) == "" {
		return nil, false
	}
	return &VerifiedLogHead{Seq: pin.LogSeq, EntryHash: pin.LogEntryHash, CurrentDIDKey: pin.DIDKey}, true
}

// saveIdentityCheckpoint advances the checkpoint for (registry, stable ID) to
// a verified head. Reading, comparing and saving are one critical section, so
// two verifications cannot both pass the comparison and write out of order. A
// lower sequence is a rollback and an equal sequence with another entry a
// fork; both are refused. A failed save marks the store not durable.
func (c *Client) saveIdentityCheckpoint(write identityCheckpointWrite) error {
	if c.pinStore == nil || !write.hasHead() {
		return nil
	}
	c.pinStore.mu.Lock()
	defer c.pinStore.mu.Unlock()
	takeBack := c.pinStore.keepIdentity(write.StableID, "")
	if err := c.recordIdentityCheckpoint(write); err != nil {
		return err
	}
	if err := c.savePinStore(); err != nil {
		c.pinStore.undurable.Store(true)
		takeBack()
		return err
	}
	return nil
}

// keepIdentity remembers what the store has of an identity and of an address, and
// returns what puts it back: a write that is refused leaves nothing in memory
// that a later one would try again. The caller holds the store's lock.
func (ps *PinStore) keepIdentity(stableID, address string) func() {
	heads, hadHeads := ps.unknown[receivedHeadsField]
	pin, hadPin := ps.Pins[stableID]
	var pinned Pin
	if hadPin && pin != nil {
		pinned = *pin
	}
	at, hadAddress := ps.Addresses[address]
	old, hadOld := ps.Addresses[pinned.Address]
	undurable := ps.undurable.Load()
	return func() {
		ps.undurable.Store(undurable) // Memory holds again what the file does.
		if hadHeads {
			ps.unknown[receivedHeadsField] = heads
		} else {
			delete(ps.unknown, receivedHeadsField)
		}
		if address != "" {
			if hadAddress {
				ps.Addresses[address] = at
			} else {
				delete(ps.Addresses, address)
			}
		}
		if !hadPin {
			delete(ps.Pins, stableID)
			return
		}
		*pin = pinned
		ps.Pins[stableID] = pin
		if hadOld {
			ps.Addresses[pinned.Address] = old
		}
	}
}

func (w identityCheckpointWrite) hasHead() bool {
	return w.Head != nil && w.Head.Seq >= 1 && strings.TrimSpace(w.Head.EntryHash) != ""
}

// recordIdentityCheckpoint is saveIdentityCheckpoint without the write to disk,
// for a caller that holds the pin store lock and writes a pin with it.
func (c *Client) recordIdentityCheckpoint(write identityCheckpointWrite) error {
	if err := c.mayWrite(write); err != nil {
		return err
	}
	heads, err := c.identityCheckpoints()
	if err != nil {
		return err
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
	if old == nil || old.Seq < write.Head.Seq {
		heads[write.RegistryURL][write.StableID] = write.Head
	}
	if err := c.pinStore.setRootField(receivedHeadsField, heads, len(heads)); err != nil {
		return err
	}
	if write.CarriesPinAnchor {
		if pin, ok := c.pinStore.Pins[write.StableID]; ok && pin != nil {
			pin.LogSeq, pin.LogEntryHash = 0, ""
		}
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
