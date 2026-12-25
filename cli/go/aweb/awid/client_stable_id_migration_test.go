package awid

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A stable id is one key and a pin carries one address, so an identity reachable
// at a second address cannot be migrated onto a stable-id key that already holds
// a pin for another address. Migrating anyway overwrites that pin, and the store
// it produces is one this package's own loader refuses.
//
// The sequence below is three ordinary messages, all verified: first contact at
// one address carrying the stable id, first contact at a second address before
// the stable id is published, then a later message from the second address once
// it is.

func migrationClient(t *testing.T, path string) (*Client, *PinStore) {
	t.Helper()

	c, err := New("http://example")
	if err != nil {
		t.Fatal(err)
	}
	ps := NewPinStore()
	c.SetPinStore(ps, path)
	c.SetResolver(registryNaming{did: migrationDID, stableID: migrationStableID})
	return c, ps
}

const (
	migrationDID      = "did:key:z6Mks3e5U8apRpvF9c8mpPGZ3TQyeG2gXpv4qcbF8DvnVSpB"
	migrationOtherDID = "did:key:z6Mkf5rGMoatrSj1f4CyvuHBeXJELe9RPdzo2PKGNCKVtZxP"
	migrationStableID = "did:aw:49RVkxsgqYDxawqpb77fvYEmHw1t"
)

// seeAtBothAddresses drives the two ordinary first contacts that leave the same
// agent pinned under its stable id at one address and its did:key at another.
func seeAtBothAddresses(t *testing.T, c *Client) {
	t.Helper()

	ctx := context.Background()
	c.NormalizeSenderTrust(ctx, Verified, "acme.com/bob", migrationDID, migrationStableID, nil, nil, nil)
	c.NormalizeSenderTrust(ctx, Verified, "acme.com/alice", migrationDID, "", nil, nil, nil)
}

func TestStableIDMigrationKeepsBothPinsWhenTheKeyIsOccupied(t *testing.T) {
	t.Parallel()

	c, ps := migrationClient(t, "")
	seeAtBothAddresses(t, c)

	c.NormalizeSenderTrust(context.Background(), Verified, "acme.com/alice", migrationDID, migrationStableID, nil, nil, nil)

	if pin, ok := ps.Pins[migrationStableID]; !ok || pin.Address != "acme.com/bob" {
		t.Fatalf("the stable-id pin was destroyed or moved: %+v", ps.Pins[migrationStableID])
	}
	if pin, ok := ps.Pins[migrationDID]; !ok || pin.Address != "acme.com/alice" {
		t.Fatalf("the did:key pin was destroyed or moved: %+v", ps.Pins[migrationDID])
	}

	data, err := ps.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePinStore(data); err != nil {
		t.Fatalf("the store this wrote cannot be loaded back: %v", err)
	}
}

// The verdict at the second address is the second-order effect of declining:
// the reverse entry there still points at the did:key, so the check must be made
// against the did:key and not the stable id, or a legitimate agent is reported
// as an identity mismatch.
func TestStableIDMigrationDeclinedStillVerifiesTheSecondAddress(t *testing.T) {
	t.Parallel()

	c, _ := migrationClient(t, "")
	seeAtBothAddresses(t, c)

	status, _ := c.NormalizeSenderTrust(context.Background(), Verified, "acme.com/alice", migrationDID, migrationStableID, nil, nil, nil)
	if status != Verified {
		t.Fatalf("status=%q, want %q: declining the migration must not fail a legitimate sender", status, Verified)
	}
}

func TestStableIDMigrationDeclinedStoreSurvivesRestart(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "known_agents.yaml")
	c, _ := migrationClient(t, path)
	seeAtBothAddresses(t, c)
	c.NormalizeSenderTrust(context.Background(), Verified, "acme.com/alice", migrationDID, migrationStableID, nil, nil, nil)

	if _, err := os.ReadFile(path); err != nil {
		t.Fatalf("nothing was persisted: %v", err)
	}
	reloaded, err := LoadPinStore(path)
	if err != nil {
		t.Fatalf("the next start cannot load the store: %v", err)
	}
	if got := reloaded.CheckPin("acme.com/bob", migrationStableID, IdentityModeGlobal); got != PinOK {
		t.Fatalf("CheckPin(bob)=%v, want %v: the pin for the first address was lost", got, PinOK)
	}
	if got := reloaded.CheckPin("acme.com/alice", migrationDID, IdentityModeGlobal); got != PinOK {
		t.Fatalf("CheckPin(alice)=%v, want %v", got, PinOK)
	}
}

// The action is the same whenever the key is occupied; the reported reason is
// not, because the operator situations differ. An occupant proven to be the same
// identity is benign, a different one is a conflict, and one that cannot be
// classified is repairable by recording its did:key.
func TestStableIDMigrationReportsWhyItDeclined(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		occupantDID string
		wantOutcome PinMigrationOutcome
	}{
		{"same identity at two addresses", migrationDID, PinMigrationSameIdentity},
		{"a different identity holds the stable id", migrationOtherDID, PinMigrationConflict},
		{"occupant did:key not recorded", "", PinMigrationUnclassifiable},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, ps := migrationClient(t, "")
			ps.StorePin(migrationStableID, "acme.com/bob", "", "")
			ps.Pins[migrationStableID].StableID = migrationStableID
			ps.Pins[migrationStableID].DIDKey = tc.occupantDID
			ps.StorePin(migrationDID, "acme.com/alice", "", "")

			var got []PinMigrationDecline
			c.SetPinMigrationObserver(func(d PinMigrationDecline) { got = append(got, d) })

			c.NormalizeSenderTrust(context.Background(), Verified, "acme.com/alice", migrationDID, migrationStableID, nil, nil, nil)

			if len(got) != 1 {
				t.Fatalf("observer calls=%d, want exactly 1", len(got))
			}
			if got[0].Outcome != tc.wantOutcome {
				t.Fatalf("outcome=%q, want %q", got[0].Outcome, tc.wantOutcome)
			}
			if got[0].StableID != migrationStableID || got[0].Address != "acme.com/alice" {
				t.Fatalf("decline does not identify the situation: %+v", got[0])
			}
		})
	}
}

// What a stored entry vouches for when a message claims a permanent ID.
func TestClaimedIDEntryConformanceVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "test-vectors", "trust", "claimed-id-entry-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	type entry struct {
		Under    string  `json:"under"`
		StableID *string `json:"stable_id"`
		DIDKey   string  `json:"did_key"`
	}
	var file struct {
		Schema  string `json:"schema"`
		Address string `json:"address"`
		FromDID string `json:"from_did"`
		Vectors []struct {
			Name           string             `json:"name"`
			Entry          *entry             `json:"entry"`
			ClaimedID      string             `json:"claimed_id"`
			Registry       string             `json:"registry"`
			ExpectedStatus VerificationStatus `json:"expected_status"`
			ExpectedEntry  json.RawMessage    `json:"expected_entry"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if file.Schema != "aweb.trust.claimed-id-entry.v1" || len(file.Vectors) == 0 {
		t.Fatalf("schema=%q with %d vectors", file.Schema, len(file.Vectors))
	}
	for _, vector := range file.Vectors {
		t.Run(vector.Name, func(t *testing.T) {
			c, pins := migrationClient(t, "")
			if e := vector.Entry; e != nil {
				pins.StorePin(e.Under, file.Address, "", "")
				pins.Pins[e.Under].DIDKey = e.DIDKey
				if e.StableID != nil {
					pins.Pins[e.Under].StableID = *e.StableID
					// It stands beside the state accepted at the ID's home.
					setCheckpoint(t, pins, "https://home.registry.test", *e.StableID, &DidKeyEvidence{Seq: 1, EntryHash: strings.Repeat("a", 64)}, e.DIDKey)
				}
			}
			switch vector.Registry {
			case "confirms":
				c.SetResolver(registryNaming{did: file.FromDID, stableID: vector.ClaimedID})
			case "absent":
				c.SetResolver(registryByAddress{})
			case "unavailable":
				silent := NewRegistryResolver(registryRoutingHTTPClient(t, nil), &registryTXTResolver{lookups: map[string]registryTXTLookup{"_awid.acme.com": {err: &net.DNSError{Err: "i/o timeout", IsTimeout: true}}}})
				routeUntrustedResolverRegistriesToInjectedClient(silent)
				c.SetResolver(&ChainResolver{Registry: silent})
			default:
				t.Fatalf("registry=%q", vector.Registry)
			}
			got, _ := c.NormalizeReceivedSender(context.Background(), Verified, ReceivedSender{Address: file.Address, Alias: "bob", DID: file.FromDID, StableID: vector.ClaimedID})
			if got != vector.ExpectedStatus {
				t.Errorf("status=%s, want %s", got, vector.ExpectedStatus)
			}
			if vector.ExpectedEntry == nil {
				return
			}
			var want *entry
			if err := json.Unmarshal(vector.ExpectedEntry, &want); err != nil {
				t.Fatal(err)
			}
			under := pins.Addresses[file.Address]
			if want == nil {
				if under != "" || len(pins.Pins) != 0 {
					t.Errorf("an entry was written: %+v", pins)
				}
				return
			}
			pin := pins.Pins[under]
			if under != want.Under || pin == nil || len(pins.Pins) != 1 || pin.DIDKey != want.DIDKey || want.StableID == nil && pin.StableID != "" || want.StableID != nil && pin.StableID != *want.StableID {
				t.Errorf("the entry is under %q, %+v; want %+v", under, pin, want)
			}
		})
	}
}

// An entry of a key alone vouches for no permanent ID: a message that claims
// one is stale, and the entry stays, until the registry confirms it. The same
// message then reads verified.
func TestAKeyOnlyEntryWaitsForTheRegistryToConfirmTheID(t *testing.T) {
	const address = "acme.com/bob"
	ctx := context.Background()
	c, pins := migrationClient(t, "")
	registry := registryNaming{did: migrationDID, stableID: migrationStableID}
	away := stubIdentityResolver{resolve: func(context.Context, string) (*ResolvedIdentity, error) { return nil, context.DeadlineExceeded }}
	read := func(stableID string) VerificationStatus {
		// The registry's answer is asked again, as by the next command.
		c.metaCache.Delete(address)
		status, _ := c.NormalizeReceivedSender(ctx, Verified, ReceivedSender{Address: address, Alias: "bob", DID: migrationDID, StableID: stableID})
		return status
	}

	pins.StorePin(migrationDID, address, "", "")
	c.SetResolver(away)
	for _, claimed := range []string{migrationStableID, "did:aw:another"} {
		if got := read(claimed); got != VerificationStale || pins.Addresses[address] != migrationDID || len(pins.Pins) != 1 || pins.Pins[migrationDID].StableID != "" {
			t.Fatalf("%s with the registry away: %s, entries %+v", claimed, got, pins)
		}
	}
	c.SetResolver(registry)
	if got := read(migrationStableID); got != Verified || pins.Addresses[address] != migrationStableID || len(pins.Pins) != 1 {
		t.Fatalf("with the registry's answer: %s, entries %+v", got, pins)
	}
	c.SetResolver(away)
	if got := read(migrationStableID); got != VerificationStale {
		t.Fatalf("with an entry of the ID, no saved state and the registry away: %s", got)
	}
}
