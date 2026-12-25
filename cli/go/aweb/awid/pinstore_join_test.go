package awid

import (
	"testing"
	"time"
)

const joinRegistry = "https://registry"

func pinned(t *testing.T, id, address, key, seen string) *PinStore {
	t.Helper()
	store := NewPinStore()
	store.StorePin(id, address, "", "")
	store.Pins[id].DIDKey, store.Pins[id].FirstSeen, store.Pins[id].LastSeen = key, seen, seen
	return store
}

func head(seq int, entry, key string) VerifiedLogHead {
	return VerifiedLogHead{Seq: seq, EntryHash: hash(entry), CurrentDIDKey: key}
}

// Two connections of one person each learned of another sender: the joined
// store has both, whichever is given first.
func TestJoinKeepsWhatEachStoreLearned(t *testing.T) {
	a := withCheckpoint(t, pinned(t, "did:aw:a", "a.test/a", "did:key:zA", "2026-01-01T00:00:00Z"), joinRegistry, "did:aw:a", head(1, "a", "did:key:zA"))
	b := withCheckpoint(t, pinned(t, "did:aw:b", "b.test/b", "did:key:zB", "2026-01-02T00:00:00Z"), joinRegistry, "did:aw:b", head(3, "b", "did:key:zB"))
	one, err := JoinPinStores(a, b)
	if err != nil {
		t.Fatal(err)
	}
	other, err := JoinPinStores(b, a)
	if err != nil || !one.SemanticallyEqual(other) {
		t.Fatalf("the order changes the joined store: %v", err)
	}
	if len(one.Pins) != 2 || one.Addresses["a.test/a"] != "did:aw:a" || one.Addresses["b.test/b"] != "did:aw:b" {
		t.Fatalf("pins %v, addresses %v", one.Pins, one.Addresses)
	}
	keys, err := currentHeadKeys(one.unknown[receivedHeadsField])
	if err != nil || keys["did:aw:a"] != "did:key:zA" || keys["did:aw:b"] != "did:key:zB" {
		t.Fatalf("heads %v: %v", keys, err)
	}
}

// A connection that began before a sender's key rotated read an old mail of
// theirs last: the pin of the latest verified head stays, not the one that was
// seen last. With no head to tell, the one seen last does.
func TestJoinKeepsThePinOfTheLatestHead(t *testing.T) {
	rotated := withCheckpoint(t, pinned(t, "did:aw:a", "a.test/a", "did:key:zNew", "2026-01-02T00:00:00Z"), joinRegistry, "did:aw:a", head(2, "b", "did:key:zNew"))
	old := withCheckpoint(t, pinned(t, "did:aw:a", "a.test/a", "did:key:zOld", "2026-01-03T00:00:00Z"), joinRegistry, "did:aw:a", head(1, "a", "did:key:zOld"))
	for _, stores := range [][]*PinStore{{rotated, old}, {old, rotated}} {
		joined, err := JoinPinStores(stores...)
		if err != nil {
			t.Fatal(err)
		}
		if pin := joined.Pins["did:aw:a"]; pin.DIDKey != "did:key:zNew" || pin.FirstSeen != "2026-01-02T00:00:00Z" {
			t.Fatalf("joined pin %+v", pin)
		}
	}
	joined, err := JoinPinStores(
		pinned(t, "did:aw:a", "a.test/a", "did:key:zNew", "2026-01-02T00:00:00Z"),
		pinned(t, "did:aw:a", "a.test/a", "did:key:zOld", "2026-01-03T00:00:00Z"))
	if err != nil || joined.Pins["did:aw:a"].DIDKey != "did:key:zOld" {
		t.Fatalf("with no head: %+v, %v", joined.Pins["did:aw:a"], err)
	}
}

// Two histories of one identity at one sequence are a fork: the identity is
// marked at that registry, once, whatever the order and however often its
// stores are joined, and a later entry does not take the mark away. Everything
// else that the stores learned is there.
func TestJoinMarksAFork(t *testing.T) {
	a := withCheckpoint(t, pinned(t, "did:aw:b", "b.test/b", "did:key:zB", "2026-01-02T00:00:00Z"), joinRegistry, "did:aw:a", head(2, "a", "did:key:zA"))
	b := withCheckpoint(t, NewPinStore(), joinRegistry, "did:aw:a", head(2, "b", "did:key:zB"))
	longer := withCheckpoint(t, NewPinStore(), joinRegistry, "did:aw:a", head(3, "c", "did:key:zC"))
	join := func(stores ...*PinStore) *PinStore {
		t.Helper()
		joined, err := JoinPinStores(stores...)
		if err != nil {
			t.Fatal(err)
		}
		return joined
	}
	want := join(a, b, longer)
	if !want.identityForkedAt(joinRegistry, "did:aw:a") || want.identityForkedAt("https://other", "did:aw:a") || want.IdentityForked("did:aw:b") || want.Pins["did:aw:b"] == nil {
		t.Fatalf("joined %+v", want.unknown)
	}
	if keys, err := currentHeadKeys(want.unknown[receivedHeadsField]); err != nil || keys["did:aw:a"] != "did:key:zC" {
		t.Fatalf("heads %v: %v", keys, err)
	}
	for _, stores := range [][]*PinStore{
		{a, longer, b}, {b, a, longer}, {b, longer, a}, {longer, a, b}, {longer, b, a}, {a, b, longer, a, b},
		{join(a, b), longer}, {longer, join(b, a)}, {want, a}, {b, want}, {want, want}, {want},
	} {
		if got := join(stores...); !got.SemanticallyEqual(want) {
			t.Fatalf("joined %+v, want %+v", got.unknown, want.unknown)
		}
	}
	if marks, err := want.forkedIdentities(); err != nil || len(marks) != 1 || len(marks[joinRegistry]) != 1 {
		t.Fatalf("marks %v", marks)
	}
}

// A history that is only longer than another is no fork.
func TestJoinDoesNotMarkALongerHistory(t *testing.T) {
	joined, err := JoinPinStores(
		withCheckpoint(t, NewPinStore(), joinRegistry, "did:aw:a", head(2, "a", "did:key:zA")),
		withCheckpoint(t, NewPinStore(), joinRegistry, "did:aw:a", head(3, "b", "did:key:zB")),
		withCheckpoint(t, NewPinStore(), "https://other", "did:aw:a", head(2, "c", "did:key:zC")))
	if err != nil || joined.IdentityForked("did:aw:a") {
		t.Fatalf("joined %+v: %v", joined, err)
	}
}

// An address that moved to another identity stays with the one seen last, and
// the store that comes out is one that a reader accepts.
func TestJoinGivesAMovedAddressToTheLaterIdentity(t *testing.T) {
	joined, err := JoinPinStores(
		pinned(t, "did:aw:new", "a.test/a", "did:key:zNew", "2026-01-03T00:00:00Z"),
		pinned(t, "did:aw:old", "a.test/a", "did:key:zOld", "2026-01-02T00:00:00Z"))
	if err != nil || len(joined.Pins) != 1 || joined.Addresses["a.test/a"] != "did:aw:new" {
		t.Fatalf("joined %+v: %v", joined, err)
	}
}

// The times that every read moves are no news; a new key and a new head are.
func TestSameTrustLeavesOutOnlyTheTimes(t *testing.T) {
	first := head(1, "a", "did:key:zA")
	later := first
	later.FetchedAt = time.Now()
	store := func(seen, key string, h VerifiedLogHead) *PinStore {
		s := withCheckpoint(t, pinned(t, "did:aw:a", "a.test/a", key, seen), joinRegistry, "did:aw:a", h)
		s.Pins["did:aw:a"].FirstSeen = "2026-01-01T00:00:00Z"
		return s
	}
	base := store("2026-01-01T00:00:00Z", "did:key:zA", first)
	if !base.SameTrust(store("2026-01-09T00:00:00Z", "did:key:zA", later)) {
		t.Fatal("a later reading of the same trust is news")
	}
	if base.SameTrust(store("2026-01-01T00:00:00Z", "did:key:zB", first)) || base.SameTrust(store("2026-01-01T00:00:00Z", "did:key:zA", head(2, "b", "did:key:zA"))) || base.SameTrust(NewPinStore()) {
		t.Fatal("another key, another head or nothing is the same trust")
	}
}
